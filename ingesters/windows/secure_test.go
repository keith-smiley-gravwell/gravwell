//go:build windows

/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const fileAllAccess = 0x1f01ff // FILE_ALL_ACCESS, the SDDL "FA" right

func TestLockDir(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("setting the owner to Administrators needs an elevated token")
	}
	root := filepath.Join(t.TempDir(), `gravwell`)
	sub := filepath.Join(root, `windows`)
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sub, `windows.cfg`)
	if err := os.WriteFile(cfg, []byte(`x`), 0600); err != nil {
		t.Fatal(err)
	}
	// an explicit grant to Users on a child must be removed
	sd, err := windows.SecurityDescriptorFromString(`D:(A;;FA;;;BU)`)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err = windows.SetNamedSecurityInfo(cfg, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	// a junction inside the tree must not carry the change to its target
	outside := filepath.Join(t.TempDir(), `outside`)
	if err = os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(outside, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(`cmd`, `/c`, `mklink`, `/J`, filepath.Join(sub, `link`), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	before := sddl(t, outside)
	if err = lockDir(root); err != nil {
		t.Fatal(err)
	}
	if after := sddl(t, outside); after != before {
		t.Errorf("junction target changed from %s to %s", before, after)
	}
	for _, p := range []string{root, sub, cfg} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if owner, _, _ := sd.Owner(); !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			t.Errorf("%s: owner %s is not Administrators", p, owner)
		}
		ctl, _, _ := sd.Control()
		if p == root && ctl&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s: DACL still inherits from ProgramData", p)
		}
		dacl, _, _ := sd.DACL()
		if dacl.AceCount != 2 {
			t.Errorf("%s: expected 2 ACEs, got %s", p, sd)
		}
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err = windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatal(err)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != fileAllAccess ||
				!(sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
				t.Errorf("%s: unexpected ACE in %s", p, sd)
			}
		}
	}
	if err = lockDir(cfg); err == nil {
		t.Fatal("expected an error locking a file")
	}
}

func sddl(t *testing.T, p string) string {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}
