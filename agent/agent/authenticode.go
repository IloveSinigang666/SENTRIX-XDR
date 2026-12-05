package agent

// Embedded Authenticode signer extraction: for the publisher-trust layer the
// agent needs WHO signed a binary, not just that it is signed. Vendor software
// (Spotify, Brave, Steam...) carries an embedded Authenticode signature; the
// signer's display name becomes the trusted-publisher identity. Windows
// components are catalog-signed (no embedded signature) and return "".
//
// Approach: read the PE certificate table (data directory 4, where each entry
// is a WIN_CERTIFICATE wrapping a PKCS7 SignedData blob), then decode the blob
// with CryptMsg and pull the signer certificate (CMSG_SIGNER_CERT_PARAM).

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"os"

	"debug/pe"
)

const winCertTypePKCSSigned = 0x0002

// EmbeddedSigner returns the signer's simple display name from the file's
// embedded Authenticode signature, or "" when none is present or anything
// fails (callers treat "" as "publisher unknown").
func EmbeddedSigner(path string) string {
	blob := embeddedSignatureBlob(path)
	if len(blob) == 0 {
		return ""
	}
	return signerNameFromPKCS7(blob)
}

// embeddedSignatureBlob extracts the first PKCS_SIGNED_DATA entry from the
// PE security directory (data directory index 4 - its VirtualAddress is a
// FILE offset for the certificate table).
func embeddedSignatureBlob(path string) []byte {
	f, err := pe.Open(path)
	if err != nil {
		os.Stderr.WriteString("BLOB-DEBUG: pe.Open failed\n")
		return nil
	}
	defer f.Close()
	oh64, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		os.Stderr.WriteString("BLOB-DEBUG: not opt64\n")
		return nil // 32-bit images are not part of the trust model
	}
	sec := oh64.DataDirectory[4] // IMAGE_DIRECTORY_ENTRY_SECURITY
	if sec.VirtualAddress == 0 || sec.Size < 8 {
		os.Stderr.WriteString("BLOB-DEBUG: secdir empty\n")
		return nil
	}
	of, err := os.Open(path)
	if err != nil {
		os.Stderr.WriteString("BLOB-DEBUG: os.Open failed\n")
		return nil
	}
	defer of.Close()
	raw := make([]byte, sec.Size)
	if _, err := of.ReadAt(raw, int64(sec.VirtualAddress)); err != nil {
		os.Stderr.WriteString("BLOB-DEBUG: ReadAt failed\n")
		return nil
	}
	// walk WIN_CERTIFICATE entries: dwLength(4), wRevision(2), wCertificateType(2)
	for off := 0; off+8 <= len(raw); {
		length := int(binary.LittleEndian.Uint32(raw[off:]))
		if length < 8 || off+length > len(raw) {
			return nil
		}
		certType := binary.LittleEndian.Uint16(raw[off+6:]) // offset 6, after wRevision
		if certType == winCertTypePKCSSigned {
			return raw[off+8 : off+length]
		}
		off += (length + 7) &^ 7 // entries are 8-byte aligned
	}
	return nil
}

// PKCS7 ContentInfo wrapping Authenticode SignedData (RFC 5652), decoded
// just deep enough to reach the embedded certificates.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	SignedData  signedData `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int                        `asn1:"optional"`
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContent     encapsulatedContent
	Certificates     []asn1.RawValue `asn1:"optional,set,tag:0"`
	SignerInfos      []signerInfo    `asn1:"set"`
}

type encapsulatedContent struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte `asn1:"optional,explicit,tag:0"`
}

// signerInfo: only the head of the SEQUENCE is declared - Go's asn1 ignores
// trailing (signedAttrs etc.) fields of the encoded body.
type signerInfo struct {
	Version         int
	SID             issuerAndSerial
	DigestAlgorithm pkix.AlgorithmIdentifier
}

type issuerAndSerial struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}

// signerNameFromPKCS7 decodes the PKCS7 SignedData blob and returns the
// subject common name of the LEAF certificate - the one SignerInfos.sid
// references (issuer + serial match). The table also carries the CA chain;
// without a sid match we fall back to the first non-CA cert.
func signerNameFromPKCS7(blob []byte) string {
	var ci contentInfo
	if _, err := asn1.Unmarshal(blob, &ci); err != nil {
		return ""
	}
	fallback := ""
	for _, raw := range ci.SignedData.Certificates {
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			continue
		}
		if fallback == "" && cert.Subject.CommonName != "" && !cert.IsCA {
			fallback = cert.Subject.CommonName
		}
		for _, si := range ci.SignedData.SignerInfos {
			if si.SID.SerialNumber == nil {
				continue
			}
			if bytes.Equal(cert.RawIssuer, si.SID.IssuerName.FullBytes) &&
				cert.SerialNumber.Cmp(si.SID.SerialNumber) == 0 {
				return cert.Subject.CommonName
			}
		}
	}
	return fallback
}
