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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/gravwell/gravwell/v3/ingesters/windows/wincfg"
)

// adminOnlySDDL: owned by Administrators, full control for SYSTEM (the service)
// and Administrators only, inherited by everything below, nothing inherited from ProgramData.
const adminOnlySDDL = `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`

// gravwellProgramData is %PROGRAMDATA%\gravwell, shared by all Gravwell ingesters.
func gravwellProgramData() (string, error) {
	return wincfg.ProgramDataPath(`gravwell`)
}

// runSecureProgramData locks down %PROGRAMDATA%\gravwell; used by the installer.
func runSecureProgramData() int {
	dir, err := gravwellProgramData()
	if err == nil {
		// files a user created before install may not grant us WRITE_DAC; taking ownership fixes that
		if err = enablePrivilege(`SeTakeOwnershipPrivilege`); err == nil {
			if err = os.MkdirAll(dir, 0700); err == nil {
				err = lockDir(dir)
			}
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to restrict %s to administrators: %v\n", dir, err)
		return 1
	}
	fmt.Printf("restricted %s to administrators\n", dir)
	return 0
}

// lockDir applies adminOnlySDDL to root and resets everything below it to
// inherit only from root.  Every change goes through a handle opened without
// following reparse points and checked to still be inside root, so a junction
// planted or swapped in during the walk cannot redirect the change elsewhere.
func lockDir(root string) error {
	sd, err := windows.SecurityDescriptorFromString(adminOnlySDDL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	h, fi, err := openNoFollow(root, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	rootFinal, err := finalPath(h)
	windows.CloseHandle(h)
	if err != nil {
		return err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return fmt.Errorf("%s is not a plain directory", root)
	}
	// root first, so nothing new can be added below while the tree is walked
	if err = setSecurity(root, rootFinal, owner, dacl, windows.PROTECTED_DACL_SECURITY_INFORMATION); err != nil {
		return err
	}
	// an empty but present DACL; ACLFromEntries(nil, nil) returns no ACL at all and panics
	esd, err := windows.SecurityDescriptorFromString(`D:`)
	if err != nil {
		return err
	}
	empty, _, err := esd.DACL()
	if err != nil {
		return err
	} else if empty == nil {
		return errors.New("empty DACL is NULL") // a NULL DACL would grant everyone access
	}
	inside := rootFinal + `\`
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		// no explicit entries and unprotected: only what root grants
		return setSecurity(p, inside, owner, empty, windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	})
}

// setSecurity sets the owner first, which grants WRITE_DAC, then the DACL.  It
// does nothing to a reparse point or to anything whose real path is not under prefix.
func setSecurity(p, prefix string, owner *windows.SID, dacl *windows.ACL, protect windows.SECURITY_INFORMATION) error {
	// one handle per step: a file a user created may only open for WRITE_DAC once we own it
	for _, step := range []struct {
		access uint32
		set    func(windows.Handle) error
	}{
		{windows.WRITE_OWNER, func(h windows.Handle) error {
			return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
		}},
		{windows.WRITE_DAC, func(h windows.Handle) error {
			return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|protect, nil, nil, dacl, nil)
		}},
	} {
		h, fi, err := openNoFollow(p, windows.READ_CONTROL|step.access)
		if err != nil {
			return fmt.Errorf("open %s: %w", p, err)
		}
		fp, err := finalPath(h)
		if err == nil && (fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !hasPrefixFold(fp, prefix)) {
			// symlink, junction or a path redirected outside root
			windows.CloseHandle(h)
			return nil
		}
		if err == nil {
			err = step.set(h)
		}
		windows.CloseHandle(h)
		if err != nil {
			return fmt.Errorf("set security of %s: %w", p, err)
		}
	}
	return nil
}

// openNoFollow opens a file or directory itself, never the target of a reparse point.
func openNoFollow(p string, access uint32) (h windows.Handle, fi windows.ByHandleFileInformation, err error) {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return
	}
	h, err = windows.CreateFile(pp, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return
	}
	if err = windows.GetFileInformationByHandle(h, &fi); err != nil {
		windows.CloseHandle(h)
	}
	return
}

// finalPath is the normalized path the handle really refers to.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // FILE_NAME_NORMALIZED|VOLUME_NAME_DOS
	if err != nil {
		return ``, err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func enablePrivilege(name string) error {
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid); err != nil {
		return err
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}
