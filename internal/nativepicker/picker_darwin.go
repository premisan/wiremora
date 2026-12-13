//go:build darwin && cgo

package nativepicker

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework CoreGraphics

#import <Cocoa/Cocoa.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdlib.h>
#include <string.h>

static NSURL *lastDirURL = nil;
static NSMenu *wrMainMenu = nil;

static int wrHasGUISession(void) {
	CFDictionaryRef dict = CGSessionCopyCurrentDictionary();
	if (dict == NULL) {
		return 0;
	}
	CFRelease(dict);
	return 1;
}

static void wrSetupMainMenu(NSApplication *app) {
	if (wrMainMenu == nil) {
		NSMenu *mainMenu = [[NSMenu alloc] init];

		// AppKit requires the first menu item (Application menu) to have a submenu
		// for key equivalents in subsequent menus (Edit) to be routed reliably.
		NSMenuItem *appMenuItem = [[NSMenuItem alloc] init];
		NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"WireMora"];
		[appMenuItem setSubmenu:appMenu];
		[mainMenu addItem:appMenuItem];

		NSMenuItem *editMenuItem = [[NSMenuItem alloc] init];
		NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];
		[editMenu addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
		NSMenuItem *redoItem = [editMenu addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"z"];
		[redoItem setKeyEquivalentModifierMask:(NSEventModifierFlagCommand | NSEventModifierFlagShift)];
		[editMenu addItem:[NSMenuItem separatorItem]];
		[editMenu addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
		[editMenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
		[editMenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
		[editMenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
		[editMenuItem setSubmenu:editMenu];
		[mainMenu addItem:editMenuItem];

		wrMainMenu = mainMenu;
	}
	[app setMainMenu:wrMainMenu];
}

static void wrInitAppKit(void) {
	@autoreleasepool {
		NSApplication *app = [NSApplication sharedApplication];
		[app setActivationPolicy:NSApplicationActivationPolicyAccessory];
		[app finishLaunching];
		wrSetupMainMenu(app);
	}
}

static void wrDrainEvents(void) {
	NSEvent *event;
	while ((event = [NSApp nextEventMatchingMask:NSEventMaskAny
	                                   untilDate:[NSDate distantPast]
	                                      inMode:NSDefaultRunLoopMode
	                                     dequeue:YES]) != nil) {
		[NSApp sendEvent:event];
	}
}

static NSModalResponse wrRunPanelModal(NSSavePanel *panel) {
	// Temporarily promote to Regular activation policy so macOS activates WireMora's
	// mainMenu (Edit: Cut/Copy/Paste/Select All/Undo/Redo) for the out-of-process
	// NSSavePanel / NSOpenPanel without triggering NSBeep on Command shortcuts.
	[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
	wrSetupMainMenu(NSApp);
	[NSApp activateIgnoringOtherApps:YES];
	NSModalResponse resp = [panel runModal];
	[panel orderOut:nil];
	[NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
	wrDrainEvents();
	return resp;
}

static char *wrPickFile(const char *promptCStr) {
	@autoreleasepool {
		NSRunningApplication *prevApp = [[NSWorkspace sharedWorkspace] frontmostApplication];

		NSOpenPanel *panel = [NSOpenPanel openPanel];
		[panel setCanChooseFiles:YES];
		[panel setCanChooseDirectories:NO];
		[panel setAllowsMultipleSelection:NO];
		[panel setResolvesAliases:YES];
		[panel setLevel:NSFloatingWindowLevel];
		if (promptCStr != NULL && promptCStr[0] != '\0') {
			[panel setMessage:[NSString stringWithUTF8String:promptCStr]];
		}
		if (lastDirURL != nil) {
			[panel setDirectoryURL:lastDirURL];
		}

		NSModalResponse resp = wrRunPanelModal(panel);

		char *result = NULL;
		if (resp == NSModalResponseOK) {
			NSURL *url = [[panel URLs] firstObject];
			if (url != nil) {
				lastDirURL = [url URLByDeletingLastPathComponent];
				const char *utf8 = [[url path] UTF8String];
				if (utf8 != NULL) {
					result = strdup(utf8);
				}
			}
		}

		if (prevApp != nil && ![prevApp isEqual:[NSRunningApplication currentApplication]]) {
			[prevApp activateWithOptions:0];
		}
		return result;
	}
}

static char *wrPickSaveFile(const char *promptCStr, const char *suggestedNameCStr) {
	@autoreleasepool {
		NSRunningApplication *prevApp = [[NSWorkspace sharedWorkspace] frontmostApplication];

		NSSavePanel *panel = [NSSavePanel savePanel];
		[panel setCanCreateDirectories:YES];
		[panel setExtensionHidden:NO];
		[panel setLevel:NSFloatingWindowLevel];
		if (promptCStr != NULL && promptCStr[0] != '\0') {
			[panel setMessage:[NSString stringWithUTF8String:promptCStr]];
		}
		if (suggestedNameCStr != NULL && suggestedNameCStr[0] != '\0') {
			[panel setNameFieldStringValue:[NSString stringWithUTF8String:suggestedNameCStr]];
		}
		if (lastDirURL != nil) {
			[panel setDirectoryURL:lastDirURL];
		}

		NSModalResponse resp = wrRunPanelModal(panel);

		char *result = NULL;
		if (resp == NSModalResponseOK) {
			NSURL *url = [panel URL];
			if (url != nil) {
				lastDirURL = [url URLByDeletingLastPathComponent];
				const char *utf8 = [[url path] UTF8String];
				if (utf8 != NULL) {
					result = strdup(utf8);
				}
			}
		}

		if (prevApp != nil && ![prevApp isEqual:[NSRunningApplication currentApplication]]) {
			[prevApp activateWithOptions:0];
		}
		return result;
	}
}
*/
import "C"

import "unsafe"

func nativeSupported() bool {
	return C.wrHasGUISession() != 0
}

func nativeInit() {
	C.wrInitAppKit()
}

func nativePickFile(prompt string) (string, bool, error) {
	var cPrompt *C.char
	if prompt != "" {
		cPrompt = C.CString(prompt)
		defer C.free(unsafe.Pointer(cPrompt))
	}
	res := C.wrPickFile(cPrompt)
	if res == nil {
		return "", true, nil
	}
	defer C.free(unsafe.Pointer(res))
	return C.GoString(res), false, nil
}

func nativePickSaveFile(prompt, suggestedName string) (string, bool, error) {
	var cPrompt *C.char
	if prompt != "" {
		cPrompt = C.CString(prompt)
		defer C.free(unsafe.Pointer(cPrompt))
	}
	var cName *C.char
	if suggestedName != "" {
		cName = C.CString(suggestedName)
		defer C.free(unsafe.Pointer(cName))
	}
	res := C.wrPickSaveFile(cPrompt, cName)
	if res == nil {
		return "", true, nil
	}
	defer C.free(unsafe.Pointer(res))
	return C.GoString(res), false, nil
}
