//go:build !darwin || !cgo

package nativepicker

func nativeSupported() bool {
	return false
}

func nativeInit() {}

func nativePickFile(_ string) (string, bool, error) {
	return "", true, nil
}

func nativePickSaveFile(_, _ string) (string, bool, error) {
	return "", true, nil
}
