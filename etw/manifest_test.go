/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package etw

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadManifest(t *testing.T) {
	mps, err := LoadManifest(filepath.Join(`testdata`, `kernel-process.xml`))
	if err != nil {
		t.Fatal(err)
	}
	if len(mps) != 1 {
		t.Fatalf("expected 1 provider, got %d", len(mps))
	}
	mp := mps[0]
	if mp.Spec.Name != `Microsoft-Windows-Kernel-Process` || mp.Spec.GUID.String() != `{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}` {
		t.Fatalf("bad provider %+v", mp.Spec)
	}
	if len(mp.Keywords) != 5 || mp.Keywords[`WINEVENT_KEYWORD_PROCESS`] != 0x10 || mp.Keywords[`WINEVENT_KEYWORD_OTHER_PRIORITY`] != 0x100 {
		t.Fatalf("bad keywords %v", mp.Keywords)
	}
	want := map[string]uint16{`PROCESSSTART`: 1, `PROCESSSTOP`: 2, `PROCESSSTOP_V1`: 2, `THREADSTART`: 3, `IMAGELOAD`: 5}
	if len(mp.Events) != len(want) {
		t.Fatalf("bad events %v", mp.Events)
	}
	for k, v := range want {
		if mp.Events[k] != v {
			t.Fatalf("event %s = %d, want %d", k, mp.Events[k], v)
		}
	}
}

func manifestDoc(providers string) string {
	return `<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events"><instrumentation><events>` + providers + `</events></instrumentation></instrumentationManifest>`
}

func TestParseManifestMultiProvider(t *testing.T) {
	mps, err := ParseManifest(strings.NewReader(manifestDoc(
		`<provider name="A" guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"/>` +
			`<provider name="B" guid="{f4e1897c-bb5d-5668-f1d8-040f4d8dd344}"><events><event value="7"/></events></provider>`)))
	if err != nil {
		t.Fatal(err)
	}
	if len(mps) != 2 || mps[0].Spec.Name != `A` || mps[1].Spec.GUID != ThreatIntelligenceGUID {
		t.Fatalf("bad providers %+v", mps)
	}
	if len(mps[1].Events) != 0 {
		t.Fatalf("event without symbol should be skipped: %v", mps[1].Events)
	}
}

func TestParseManifestErrors(t *testing.T) {
	const g = `guid="{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"`
	for name, doc := range map[string]string{
		`not xml`:      `{"json":true}`,
		`no providers`: manifestDoc(``),
		`no guid`:      manifestDoc(`<provider name="A"/>`),
		`bad guid`:     manifestDoc(`<provider name="A" guid="{nope}"/>`),
		`bad mask`:     manifestDoc(`<provider name="A" ` + g + `><keywords><keyword name="K" mask="0xZZ"/></keywords></provider>`),
		`big event`:    manifestDoc(`<provider name="A" ` + g + `><events><event symbol="E" value="65536"/></events></provider>`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseManifest(strings.NewReader(doc)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestKeywordSpecResolve(t *testing.T) {
	table := map[string]uint64{`WINEVENT_KEYWORD_PROCESS`: 0x10, `WINEVENT_KEYWORD_THREAD`: 0x20}
	ks, err := KeywordSpec{Mask: 0x1, Names: []string{`winevent_keyword_process`, `WINEVENT_KEYWORD_THREAD`}}.Resolve(table, `p`)
	if err != nil {
		t.Fatal(err)
	}
	if ks.Mask != 0x31 || len(ks.Names) != 0 {
		t.Fatalf("bad resolve %+v", ks)
	}
	if _, err = (KeywordSpec{Names: []string{`NOPE`}}).Resolve(table, `p`); err == nil || !strings.Contains(err.Error(), `NOPE`) {
		t.Fatalf("expected unknown keyword error, got %v", err)
	}
}
