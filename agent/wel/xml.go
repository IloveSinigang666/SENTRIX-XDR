package wel

import "encoding/xml"

// Event is the decoded subset of a Windows Event Log XML record that the
// Aegis ingest pipeline needs.
type Event struct {
	XMLName    xml.Name `xml:"Event"`
	System     System   `xml:"System"`
	EventData  Data     `xml:"EventData"`
	Rendering  string   `xml:"RenderingInfo>Message"`
}

type System struct {
	Provider      Name    `xml:"Provider"`
	EventID       Value   `xml:"EventID"`
	Version       uint8   `xml:"Version"`
	Level         uint8   `xml:"Level"`
	Task          uint16  `xml:"Task"`
	Opcode        uint16  `xml:"Opcode"`
	Keywords      string  `xml:"Keywords"`
	TimeCreated   TStamp  `xml:"TimeCreated"`
	EventRecordID uint64  `xml:"EventRecordID"`
	Correlation   struct{} `xml:"Correlation"`
	Execution     ProcID  `xml:"Execution"`
	Channel       string  `xml:"Channel"`
	Computer      string  `xml:"Computer"`
}

type Name struct {
	Name string `xml:"Name,attr"`
}

type Value struct {
	Value uint32 `xml:",chardata"`
}

type TStamp struct {
	SystemTime string `xml:"SystemTime,attr"`
}

type ProcID struct {
	ProcessID uint32 `xml:"ProcessID,attr"`
	ThreadID  uint32 `xml:"ThreadID,attr"`
}

type Data struct {
	Data []KV `xml:"Data"`
}

type KV struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

// Field returns the EventData value for a given key ("Image", "DestinationIp", …).
func (e Event) Field(name string) string {
	for _, d := range e.EventData.Data {
		if d.Name == name {
			return d.Value
		}
	}
	return ""
}

// Payload converts the record into the JSON map posted to the ingest API.
func (e Event) Payload() map[string]any {
	m := map[string]any{
		"provider":   e.System.Provider.Name,
		"eventId":    e.System.EventID.Value,
		"level":      e.System.Level,
		"computer":   e.System.Computer,
		"channel":    e.System.Channel,
		"recordId":   e.System.EventRecordID,
		"processId":  e.System.Execution.ProcessID,
	}
	for _, d := range e.EventData.Data {
		if d.Name == "" {
			continue
		}
		// keep payload compact: skip empty values
		if d.Value != "" {
			m[d.Name] = d.Value
		}
	}
	return m
}
