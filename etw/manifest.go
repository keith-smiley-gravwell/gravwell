/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package etw

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// ManifestProvider is what an [ETW] section needs from one <provider> in an
// instrumentation manifest: who it is and the names it declares.
type ManifestProvider struct {
	Spec     ProviderSpec
	Keywords map[string]uint64 // upper-cased keyword name -> mask
	Events   map[string]uint16 // upper-cased event symbol -> event ID
}

type xmlManifest struct {
	Providers []struct {
		Name     string `xml:"name,attr"`
		GUID     string `xml:"guid,attr"`
		Keywords []struct {
			Name string `xml:"name,attr"`
			Mask string `xml:"mask,attr"`
		} `xml:"keywords>keyword"`
		Events []struct {
			Symbol string `xml:"symbol,attr"`
			Value  string `xml:"value,attr"`
		} `xml:"events>event"`
	} `xml:"instrumentation>events>provider"`
}

// LoadManifest reads the providers declared in an instrumentation manifest XML file.
func LoadManifest(path string) ([]ManifestProvider, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	mps, err := ParseManifest(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return mps, nil
}

// ParseManifest parses an instrumentation manifest, the XML that wevtutil and mc.exe use.
func ParseManifest(r io.Reader) (mps []ManifestProvider, err error) {
	var m xmlManifest
	if err = xml.NewDecoder(r).Decode(&m); err != nil {
		return nil, err
	}
	if len(m.Providers) == 0 {
		return nil, errors.New("manifest declares no providers")
	}
	for _, p := range m.Providers {
		mp := ManifestProvider{
			Spec:     ProviderSpec{Name: strings.TrimSpace(p.Name)},
			Keywords: map[string]uint64{},
			Events:   map[string]uint16{},
		}
		if mp.Spec.GUID, err = ParseGUID(p.GUID); err != nil {
			return nil, fmt.Errorf("provider %q: %w", p.Name, err)
		}
		for _, k := range p.Keywords {
			v, perr := strconv.ParseUint(strings.TrimSpace(k.Mask), 0, 64)
			if perr != nil {
				return nil, fmt.Errorf("provider %q keyword %q: bad mask %q", p.Name, k.Name, k.Mask)
			}
			mp.Keywords[strings.ToUpper(strings.TrimSpace(k.Name))] = v
		}
		for _, e := range p.Events {
			if e.Symbol = strings.TrimSpace(e.Symbol); e.Symbol == `` {
				continue
			}
			v, perr := strconv.ParseUint(strings.TrimSpace(e.Value), 0, 16)
			if perr != nil {
				return nil, fmt.Errorf("provider %q event %q: bad value %q", p.Name, e.Symbol, e.Value)
			}
			mp.Events[strings.ToUpper(e.Symbol)] = uint16(v)
		}
		mps = append(mps, mp)
	}
	return
}
