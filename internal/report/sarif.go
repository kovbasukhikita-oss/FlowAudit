package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/kovbasukhikita-oss/FlowAudit/internal/rules"
)

const (
	sarifVersion   = "2.1.0"
	sarifSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	repoURI        = "https://github.com/kovbasukhikita-oss/FlowAudit"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool      sarifTool       `json:"tool"`
	Artifacts []sarifArtifact `json:"artifacts,omitempty"`
	Results   []sarifResult   `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string                `json:"name"`
	Version        string                `json:"version"`
	InformationURI string                `json:"informationUri"`
	Rules          []sarifRuleDescriptor `json:"rules"`
}

type sarifRuleDescriptor struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name"`
	ShortDescription     sarifText              `json:"shortDescription"`
	FullDescription      sarifText              `json:"fullDescription"`
	HelpURI              string                 `json:"helpUri,omitempty"`
	DefaultConfiguration sarifRuleConfiguration `json:"defaultConfiguration"`
	Properties           map[string]any         `json:"properties,omitempty"`
}

type sarifRuleConfiguration struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifArtifact struct {
	Location sarifArtifactLocation `json:"location"`
	Length   int64                 `json:"length,omitempty"`
}

type sarifArtifactLocation struct {
	URI   string `json:"uri"`
	Index int    `json:"index,omitempty"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	RuleIndex  int             `json:"ruleIndex"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifLogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

// RenderSARIF exports an AuditReport as a valid OASIS SARIF v2.1.0 JSON document.
func RenderSARIF(w io.Writer, rep AuditReport) error {
	catalog := rules.Catalog()
	descriptors := make([]sarifRuleDescriptor, 0, len(catalog))
	ruleIndexMap := make(map[string]int, len(catalog))

	for idx, def := range catalog {
		ruleIndexMap[def.ID] = idx
		tags := []string{"security", "network", "pcap", def.MITRE}
		if def.CWE != "" {
			tags = append(tags, def.CWE)
		}
		descriptors = append(descriptors, sarifRuleDescriptor{
			ID:               def.ID,
			Name:             def.Name,
			ShortDescription: sarifText{Text: def.ShortDescription},
			FullDescription:  sarifText{Text: def.FullDescription},
			HelpURI:          def.HelpURI,
			DefaultConfiguration: sarifRuleConfiguration{
				Level: severityToSARIFLevel(def.DefaultSeverity),
			},
			Properties: map[string]any{
				"tags":  tags,
				"mitre": def.MITRE,
			},
		})
	}

	uri := filepath.ToSlash(rep.Summary.InputFile)
	if uri == "" {
		uri = "capture.pcap"
	}

	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		rIdx, ok := ruleIndexMap[f.RuleID]
		if !ok {
			rIdx = 0
		}
		flowLabel := fmt.Sprintf("%s -> %s (%s)", formatEndpoint(f.SrcIP, f.SrcPort), formatEndpoint(f.DstIP, f.DstPort), f.Proto)
		props := map[string]any{
			"severity": f.Severity,
			"mitre":    f.MITRE,
			"src_ip":   f.SrcIP,
			"dst_ip":   f.DstIP,
			"proto":    f.Proto,
			"evidence": f.Evidence,
		}
		if f.SrcPort != 0 {
			props["src_port"] = f.SrcPort
		}
		if f.DstPort != 0 {
			props["dst_port"] = f.DstPort
		}
		if f.CWE != "" {
			props["cwe"] = f.CWE
		}
		if !f.Timestamp.IsZero() {
			props["timestamp"] = f.Timestamp.UTC().Format(time.RFC3339Nano)
		}

		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: rIdx,
			Level:     severityToSARIFLevel(f.Severity),
			Message:   sarifText{Text: f.Summary},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI:   uri,
							Index: 0,
						},
					},
					LogicalLocations: []sarifLogicalLocation{
						{
							Name: flowLabel,
							Kind: "network-flow",
						},
					},
				},
			},
			Properties: props,
		})
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "FlowAudit",
						Version:        rep.Summary.ToolVersion,
						InformationURI: repoURI,
						Rules:          descriptors,
					},
				},
				Artifacts: []sarifArtifact{
					{
						Location: sarifArtifactLocation{URI: uri, Index: 0},
						Length:   rep.Summary.FileSizeBytes,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

func severityToSARIFLevel(sev string) string {
	switch sev {
	case rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func formatEndpoint(ip string, port uint16) string {
	if port == 0 {
		return ip
	}
	return fmt.Sprintf("%s:%d", ip, port)
}
