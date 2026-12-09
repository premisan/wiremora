package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/premisan/wireremora/internal/dissect"
	"github.com/premisan/wireremora/internal/pcapio"
)

// TSharkStatus reports whether tshark is installed and usable on the host.
type TSharkStatus struct {
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
}

// DetectTShark checks for tshark in PATH or standard Homebrew/Wireshark paths.
func DetectTShark() TSharkStatus {
	candidates := []string{"tshark", "/opt/homebrew/bin/tshark", "/usr/local/bin/tshark", "/Applications/Wireshark.app/Contents/MacOS/tshark"}
	var bin string
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		return TSharkStatus{Available: false}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--version").Output()
	if err != nil {
		return TSharkStatus{Available: true, Path: bin}
	}
	firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	return TSharkStatus{Available: true, Path: bin, Version: firstLine}
}

// DeepDissectPacket runs tshark on a single RawPacket to extract Wireshark's full protocol tree.
func DeepDissectPacket(raw *pcapio.RawPacket) ([]dissect.Layer, error) {
	st := DetectTShark()
	if !st.Available {
		return nil, fmt.Errorf("tshark not found on system")
	}

	tmp, err := os.CreateTemp("", "wireremora-pkt-*.pcap")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := pcapio.WritePCAP(tmp, raw.LinkType, []*pcapio.RawPacket{raw}); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, st.Path, "-r", tmpPath, "-T", "json", "-x")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("tshark dissect failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	var parsed []map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return nil, fmt.Errorf("parse tshark json: %w", err)
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("tshark returned no packets")
	}

	source, _ := parsed[0]["_source"].(map[string]any)
	layersMap, _ := source["layers"].(map[string]any)
	if len(layersMap) == 0 {
		return nil, fmt.Errorf("tshark returned empty layers")
	}

	// Preserve reasonable protocol ordering
	order := []string{"frame", "eth", "sll", "null", "vlan", "arp", "ip", "ipv6", "icmp", "icmpv6", "tcp", "udp", "dns", "http", "tls", "ssl", "websocket", "ssh", "data"}
	rankOf := func(k string) int {
		for i, name := range order {
			if k == name {
				return i
			}
		}
		return len(order) + 1
	}

	keys := make([]string, 0, len(layersMap))
	for k := range layersMap {
		if strings.HasSuffix(k, "_raw") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ri, rj := rankOf(keys[i]), rankOf(keys[j])
		if ri != rj {
			return ri < rj
		}
		return keys[i] < keys[j]
	})

	var layers []dissect.Layer
	for _, k := range keys {
		val := layersMap[k]
		rawArr, _ := layersMap[k+"_raw"].([]any)
		off, length := extractRawSpan(rawArr)
		fields := flattenTSharkNode(val)
		layers = append(layers, dissect.Layer{
			Name:    strings.ToUpper(k) + " (tshark)",
			Summary: fmt.Sprintf("%d dissected fields", len(fields)),
			Offset:  off,
			Length:  length,
			Fields:  fields,
		})
	}
	return layers, nil
}

func extractRawSpan(rawArr []any) (int, int) {
	// tshark -T json -x format: [hexString, position, length, bitmask, type]
	if len(rawArr) >= 3 {
		pos := toInt(rawArr[1])
		length := toInt(rawArr[2])
		return pos, length
	}
	return 0, 0
}

func flattenTSharkNode(v any) []dissect.Field {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		if strings.HasSuffix(k, "_raw") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var fields []dissect.Field
	for _, k := range keys {
		val := m[k]
		var off, length int
		if rawArr, ok := m[k+"_raw"].([]any); ok {
			off, length = extractRawSpan(rawArr)
		}
		switch tv := val.(type) {
		case string:
			fields = append(fields, dissect.Field{
				Name:   k,
				Value:  tv,
				Offset: off,
				Length: length,
			})
		case map[string]any:
			children := flattenTSharkNode(tv)
			fields = append(fields, dissect.Field{
				Name:     k,
				Value:    fmt.Sprintf("(%d items)", len(children)),
				Offset:   off,
				Length:   length,
				Children: children,
			})
		case []any:
			var strs []string
			for _, item := range tv {
				if s, ok := item.(string); ok {
					strs = append(strs, s)
				}
			}
			fields = append(fields, dissect.Field{
				Name:   k,
				Value:  strings.Join(strs, ", "),
				Offset: off,
				Length: length,
			})
		default:
			fields = append(fields, dissect.Field{
				Name:   k,
				Value:  fmt.Sprintf("%v", tv),
				Offset: off,
				Length: length,
			})
		}
	}
	return fields
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}
