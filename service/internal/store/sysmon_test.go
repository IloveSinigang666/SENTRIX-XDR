package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"aegis/internal/detect"
)

// F1: a user-path process created a remote thread in another process.
func TestRemoteThread(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"SourceImage": `C:\Users\rene\Downloads\injector.exe`,
		"TargetImage": `C:\Windows\explorer.exe`,
		"StartModule": "kernel32.dll",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "remote_thread", TS: &now, Label: "injection", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Remote thread created in another process" {
			return
		}
	}
	t.Fatalf("remote-thread detection missing: %+v", dets)
}

// F2: a user-path process opened lsass with VM_READ (0x10).
func TestProcessAccessLsass(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"SourceImage":   `C:\Users\rene\tools\lsass-dump.exe`,
		"TargetImage":   `C:\Windows\system32\lsass.exe`,
		"GrantedAccess": "0x1010",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "process_access", TS: &now, Label: "lsass read", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Cross-process memory access" {
			return
		}
	}
	t.Fatalf("process-access detection missing: %+v", dets)
}

// F3: svchost loaded a DLL from AppData.
func TestImageLoadUserPath(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"Image":       `C:\Windows\System32\svchost.exe`,
		"ImageLoaded": `C:\Users\rene\AppData\Local\Temp\evil.dll`,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "image_load", TS: &now, Label: "sideload", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "System process loaded a DLL from a user-writable path" {
			return
		}
	}
	t.Fatalf("image-load detection missing: %+v", dets)
}

// F4: a user-path process wrote a Run key.
func TestRegistryRunKey(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"Image":        `C:\Users\rene\Downloads\implant.exe`,
		"EventType":    "SetValue",
		"TargetObject": `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`,
		"Details":      `C:\Users\rene\Downloads\implant.exe`,
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "registry_event", TS: &now, Label: "run key", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Registry Run-key persistence" {
			return
		}
	}
	t.Fatalf("run-key detection missing: %+v", dets)
}

// F5: 50+ file writes under user folders within the window.
func TestFileCanary(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	now := time.Now().UTC()
	events := make([]EventIn, 0, 60)
	for i := 0; i < 55; i++ {
		ev, _ := json.Marshal(map[string]any{
			"Image":          `C:\Users\rene\crypt.exe`,
			"TargetFilename": `C:\Users\rene\Documents\docs\file` + itoa(i) + `.locked`,
		})
		events = append(events, EventIn{EndpointID: ep.ID, Type: "file_write", TS: &now, Label: "write", Payload: ev})
	}
	if _, err := db.CreateEvents(ctx, events, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "high", "", 10, 0)
	for _, d := range dets {
		if d.Title == "Mass file writes (ransomware canary)" {
			return
		}
	}
	t.Fatalf("file-canary detection missing: %+v", dets)
}

// F6: a dns_query for a domain-kind IOC fires the IOC-match detection.
func TestIocDomainHit(t *testing.T) {
	db := openTest(t)
	ctx := context.Background()
	_, ep, _ := db.EnsureLocalIdentity(ctx, HostInfo{Hostname: "test-pc"})
	engine := detect.New(db)

	if _, err := db.CreateIoc(ctx, Ioc{Type: "domain", Value: "c2.malware.example", Verdict: "malicious", Confidence: 90, Source: "test"}); err != nil {
		t.Fatalf("ioc: %v", err)
	}

	now := time.Now().UTC()
	ev, _ := json.Marshal(map[string]any{
		"Image":     `C:\Users\rene\mal\beacon.exe`,
		"QueryName": "x.c2.malware.example",
	})
	if _, err := db.CreateEvents(ctx, []EventIn{
		{EndpointID: ep.ID, Type: "dns_query", TS: &now, Label: "beacon dns", Payload: ev},
	}, false); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := engine.RunOnce(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	dets, _, _ := db.ListDetections(ctx, "", "critical", "", 10, 0)
	for _, d := range dets {
		if d.Title == "IOC match: DNS query" {
			return
		}
	}
	t.Fatalf("ioc-domain detection missing: %+v", dets)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
