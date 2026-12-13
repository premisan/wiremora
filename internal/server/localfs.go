package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/premisan/wiremora/internal/nativepicker"
)

func expandLocalPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", errors.New("path is empty")
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if p == "~" {
			p = home
		} else {
			p = filepath.Join(home, p[2:])
		}
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// pickLocalFileDialog opens the OS native file dialog and returns the selected local file path.
// Returns ("", true, true, nil) if cancelled, or ("", false, false, nil) if unsupported.
func pickLocalFileDialog(ctx context.Context) (selected string, cancelled bool, supported bool, err error) {
	if path, isCancelled, handled, pickErr := nativepicker.PickFile(ctx, "Open PCAP / PCAPNG file"); handled {
		return path, isCancelled, true, pickErr
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	switch runtime.GOOS {
	case "darwin":
		if _, lookErr := exec.LookPath("osascript"); lookErr != nil {
			return "", false, false, nil
		}
		cmd := exec.CommandContext(
			ctx,
			"osascript",
			"-e", "activate",
			"-e", `POSIX path of (choose file with prompt "Open PCAP / PCAPNG file")`,
		)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			msg := strings.TrimSpace(string(out))
			if strings.Contains(msg, "-128") || strings.Contains(strings.ToLower(msg), "cancel") {
				return "", true, true, nil
			}
			return "", false, true, fmt.Errorf("file dialog failed: %s", msg)
		}
		p := strings.TrimSpace(string(out))
		if p == "" {
			return "", true, true, nil
		}
		return p, false, true, nil

	case "linux":
		if path, lookErr := exec.LookPath("zenity"); lookErr == nil {
			cmd := exec.CommandContext(ctx, path, "--file-selection", "--title=Open PCAP / PCAPNG file", "--file-filter=PCAP files | *.pcap *.pcapng *.cap *.dmp", "--file-filter=All files | *")
			out, runErr := cmd.Output()
			if runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1 {
					return "", true, true, nil
				}
				return "", false, true, runErr
			}
			return strings.TrimSpace(string(out)), false, true, nil
		}
		if path, lookErr := exec.LookPath("kdialog"); lookErr == nil {
			cmd := exec.CommandContext(ctx, path, "--getopenfilename", ".", "*.pcap *.pcapng *.cap|PCAP files")
			out, runErr := cmd.Output()
			if runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1 {
					return "", true, true, nil
				}
				return "", false, true, runErr
			}
			return strings.TrimSpace(string(out)), false, true, nil
		}
		return "", false, false, nil

	case "windows":
		if path, lookErr := exec.LookPath("powershell"); lookErr == nil {
			ps := `Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.OpenFileDialog; $f.Filter = 'PCAP Files (*.pcap;*.pcapng;*.cap)|*.pcap;*.pcapng;*.cap|All Files (*.*)|*.*'; if ($f.ShowDialog() -eq 'OK') { Write-Output $f.FileName }`
			cmd := exec.CommandContext(ctx, path, "-NoProfile", "-STA", "-Command", ps)
			out, runErr := cmd.Output()
			if runErr != nil {
				return "", false, true, runErr
			}
			p := strings.TrimSpace(string(out))
			if p == "" {
				return "", true, true, nil
			}
			return p, false, true, nil
		}
		return "", false, false, nil

	default:
		return "", false, false, nil
	}
}

// pickLocalSaveFileDialog opens the OS native save-file dialog and returns the chosen output path.
// Returns ("", true, true, nil) if cancelled, or ("", false, false, nil) if unsupported.
func pickLocalSaveFileDialog(ctx context.Context, suggestedName string) (selected string, cancelled bool, supported bool, err error) {
	if path, isCancelled, handled, pickErr := nativepicker.PickSaveFile(ctx, "Save PCAP / PCAPNG file", suggestedName); handled {
		return path, isCancelled, true, pickErr
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	safeName := strings.NewReplacer("\"", "", "'", "", "\r", "", "\n", "", "/", "_", "\\", "_").Replace(strings.TrimSpace(suggestedName))
	if safeName == "" {
		safeName = "wiremora.pcapng"
	}

	switch runtime.GOOS {
	case "darwin":
		if _, lookErr := exec.LookPath("osascript"); lookErr != nil {
			return "", false, false, nil
		}
		script := fmt.Sprintf(`POSIX path of (choose file name with prompt "Save PCAP / PCAPNG file" default name "%s")`, safeName)
		cmd := exec.CommandContext(ctx, "osascript", "-e", "activate", "-e", script)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			msg := strings.TrimSpace(string(out))
			if strings.Contains(msg, "-128") || strings.Contains(strings.ToLower(msg), "cancel") {
				return "", true, true, nil
			}
			return "", false, true, fmt.Errorf("save dialog failed: %s", msg)
		}
		p := strings.TrimSpace(string(out))
		if p == "" {
			return "", true, true, nil
		}
		return p, false, true, nil

	case "linux":
		if path, lookErr := exec.LookPath("zenity"); lookErr == nil {
			cmd := exec.CommandContext(
				ctx,
				path,
				"--file-selection",
				"--save",
				"--confirm-overwrite",
				"--title=Save PCAP / PCAPNG file",
				"--filename="+safeName,
				"--file-filter=PCAPNG files | *.pcapng",
				"--file-filter=PCAP files | *.pcap",
				"--file-filter=All files | *",
			)
			out, runErr := cmd.Output()
			if runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1 {
					return "", true, true, nil
				}
				return "", false, true, runErr
			}
			return strings.TrimSpace(string(out)), false, true, nil
		}
		if path, lookErr := exec.LookPath("kdialog"); lookErr == nil {
			cmd := exec.CommandContext(ctx, path, "--getsavefilename", safeName, "*.pcapng *.pcap|PCAP files")
			out, runErr := cmd.Output()
			if runErr != nil {
				var exitErr *exec.ExitError
				if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1 {
					return "", true, true, nil
				}
				return "", false, true, runErr
			}
			return strings.TrimSpace(string(out)), false, true, nil
		}
		return "", false, false, nil

	case "windows":
		if path, lookErr := exec.LookPath("powershell"); lookErr == nil {
			ps := fmt.Sprintf(`Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.SaveFileDialog; $f.FileName = '%s'; $f.Filter = 'PCAPNG Files (*.pcapng)|*.pcapng|PCAP Files (*.pcap)|*.pcap|All Files (*.*)|*.*'; if ($f.ShowDialog() -eq 'OK') { Write-Output $f.FileName }`, safeName)
			cmd := exec.CommandContext(ctx, path, "-NoProfile", "-STA", "-Command", ps)
			out, runErr := cmd.Output()
			if runErr != nil {
				return "", false, true, runErr
			}
			p := strings.TrimSpace(string(out))
			if p == "" {
				return "", true, true, nil
			}
			return p, false, true, nil
		}
		return "", false, false, nil

	default:
		return "", false, false, nil
	}
}
