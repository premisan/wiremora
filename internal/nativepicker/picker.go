package nativepicker

import (
	"context"
	"sync"
)

type pickKind int

const (
	pickKindOpen pickKind = iota
	pickKindSave
)

type pickRequest struct {
	kind          pickKind
	prompt        string
	suggestedName string
	reply         chan pickReply
}

type pickReply struct {
	path      string
	cancelled bool
	supported bool
	err       error
}

var (
	reqCh   = make(chan pickRequest, 1)
	stateMu sync.RWMutex
	active  bool
	busy    bool
)

// RunMainLoop services native OS file dialog requests on the process main thread
// until stop is closed. Call this from main() after locking the OS thread.
func RunMainLoop(stop <-chan struct{}) {
	if !nativeSupported() {
		<-stop
		return
	}

	nativeInit()

	stateMu.Lock()
	active = true
	stateMu.Unlock()
	defer func() {
		stateMu.Lock()
		active = false
		stateMu.Unlock()
	}()

	for {
		select {
		case <-stop:
			return
		case req := <-reqCh:
			var (
				path      string
				cancelled bool
				err       error
			)
			if req.kind == pickKindSave {
				path, cancelled, err = nativePickSaveFile(req.prompt, req.suggestedName)
			} else {
				path, cancelled, err = nativePickFile(req.prompt)
			}
			req.reply <- pickReply{
				path:      path,
				cancelled: cancelled,
				supported: true,
				err:       err,
			}
		}
	}
}

// Active reports whether the in-process native OS picker loop is running.
func Active() bool {
	stateMu.RLock()
	ok := active
	stateMu.RUnlock()
	return ok
}

// PickFile opens the in-process native OS file dialog if active.
// Returns handled=false if no native main-thread picker is active (caller may fall back).
func PickFile(ctx context.Context, prompt string) (path string, cancelled bool, handled bool, err error) {
	return dispatchPick(ctx, pickRequest{
		kind:   pickKindOpen,
		prompt: prompt,
	})
}

// PickSaveFile opens the in-process native OS save-file dialog if active.
// Returns handled=false if no native main-thread picker is active (caller may fall back).
func PickSaveFile(ctx context.Context, prompt, suggestedName string) (path string, cancelled bool, handled bool, err error) {
	return dispatchPick(ctx, pickRequest{
		kind:          pickKindSave,
		prompt:        prompt,
		suggestedName: suggestedName,
	})
}

func dispatchPick(ctx context.Context, req pickRequest) (path string, cancelled bool, handled bool, err error) {
	stateMu.Lock()
	if !active {
		stateMu.Unlock()
		return "", false, false, nil
	}
	if busy {
		stateMu.Unlock()
		return "", true, true, nil
	}
	busy = true
	stateMu.Unlock()

	defer func() {
		stateMu.Lock()
		busy = false
		stateMu.Unlock()
	}()

	replyCh := make(chan pickReply, 1)
	req.reply = replyCh
	select {
	case reqCh <- req:
	case <-ctx.Done():
		return "", true, true, ctx.Err()
	}

	select {
	case rep := <-replyCh:
		return rep.path, rep.cancelled, true, rep.err
	case <-ctx.Done():
		return "", true, true, ctx.Err()
	}
}
