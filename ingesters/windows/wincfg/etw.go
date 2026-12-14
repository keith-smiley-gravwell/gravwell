/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package wincfg

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gravwell/gravwell/v3/etw"
	"github.com/gravwell/gravwell/v3/ingest"
	"github.com/gravwell/gravwell/v3/ingest/entry"
)

const (
	defaultETWBufferKB = 64
	minETWBufferKB     = 4
	maxETWBufferKB     = 16 * 1024

	// ETWSessionPrefix is prepended to the section name to form the ETW session name.
	ETWSessionPrefix = `Gravwell-`
)

// ETWConfig is an [ETW "name"] section.  Each section is one real-time ETW
// session with one or more providers enabled on it.
type ETWConfig struct {
	Tag_Name          string
	Provider          []string // provider names or GUIDs
	Provider_XML      []string // instrumentation manifest files, every provider in them is enabled
	Level             string   // critical, error, warning, information, verbose or 0-255
	Match_Any_Keyword []string // hex/decimal masks or keyword names
	Match_All_Keyword []string // hex/decimal masks or keyword names
	Event_ID          []string // event IDs to accept: 4688, 1-10, or CSV
	Buffer_Size_KB    int
	Preprocessor      []string

	providers []etw.ProviderSpec
	level     uint8
	anyKW     etw.KeywordSpec
	allKW     etw.KeywordSpec
	eventIDs  []uint16
}

// Validate parses the section and applies defaults.
func (e *ETWConfig) Validate(name string) (err error) {
	e.Tag_Name = strings.TrimSpace(e.Tag_Name)
	if e.Tag_Name == `` {
		e.Tag_Name = entry.DefaultTagName
	}
	if ingest.CheckTag(e.Tag_Name) != nil {
		return errors.New("invalid characters in Tag-Name " + e.Tag_Name)
	}
	if len(e.Provider) == 0 && len(e.Provider_XML) == 0 {
		return errors.New("no Provider or Provider-XML specified")
	}
	e.providers = e.providers[:0]
	seen := map[string]bool{}
	add := func(ps etw.ProviderSpec) error {
		// a provider can be named by GUID or name, check both
		keys := []string{strings.ToLower(ps.Name)}
		if ps.Resolved() {
			keys = append(keys, ps.GUID.String())
		}
		for _, k := range keys {
			if k != `` && seen[k] {
				return fmt.Errorf("duplicate Provider %q", ps)
			}
		}
		for _, k := range keys {
			seen[k] = true
		}
		e.providers = append(e.providers, ps)
		return nil
	}
	for _, p := range e.Provider {
		var ps etw.ProviderSpec
		if ps, err = etw.ParseProvider(p); err != nil {
			return
		}
		if err = add(ps); err != nil {
			return
		}
	}
	var manifest []etw.ManifestProvider
	for _, path := range e.Provider_XML {
		var mps []etw.ManifestProvider
		if mps, err = etw.LoadManifest(strings.TrimSpace(path)); err != nil {
			return fmt.Errorf("Provider-XML %w", err)
		}
		for _, mp := range mps {
			if err = add(mp.Spec); err != nil {
				return
			}
		}
		manifest = append(manifest, mps...)
	}
	if e.level, err = etw.ParseLevel(e.Level); err != nil {
		return
	}
	if e.anyKW, err = etw.ParseKeywords(e.Match_Any_Keyword); err != nil {
		return
	}
	if e.allKW, err = etw.ParseKeywords(e.Match_All_Keyword); err != nil {
		return
	}
	if (len(e.anyKW.Names) > 0 || len(e.allKW.Names) > 0) && len(e.providers) > 1 {
		return errors.New("keyword names may only be used with a single Provider, use numeric masks instead")
	}
	eventIDs := e.Event_ID
	if len(e.providers) == 1 && len(manifest) == 1 {
		// names are known now, so typos fail at startup and the provider need not be registered
		mp := manifest[0]
		if e.anyKW, err = e.anyKW.Resolve(mp.Keywords, mp.Spec.String()); err != nil {
			return
		}
		if e.allKW, err = e.allKW.Resolve(mp.Keywords, mp.Spec.String()); err != nil {
			return
		}
		eventIDs = eventSymbols(e.Event_ID, mp.Events)
	}
	if e.eventIDs, err = etw.ParseEventIDs(eventIDs); err != nil {
		return
	}
	if err = etw.ValidSessionName(ETWSessionPrefix + name); err != nil {
		return
	}
	if e.Buffer_Size_KB == 0 {
		e.Buffer_Size_KB = defaultETWBufferKB
	} else if e.Buffer_Size_KB < minETWBufferKB || e.Buffer_Size_KB > maxETWBufferKB {
		return fmt.Errorf("Buffer-Size-KB must be between %d and %d", minETWBufferKB, maxETWBufferKB)
	}
	return nil
}

// Params converts a validated section into session parameters.
func (e *ETWConfig) Params(name string) etw.SessionParams {
	sp := etw.SessionParams{
		Name:         name,
		SessionName:  ETWSessionPrefix + name,
		BufferSizeKB: uint32(e.Buffer_Size_KB),
	}
	for _, p := range e.providers {
		sp.Providers = append(sp.Providers, etw.ProviderParams{
			Provider: p,
			Level:    e.level,
			MatchAny: e.anyKW,
			MatchAll: e.allKW,
			EventIDs: append([]uint16(nil), e.eventIDs...),
		})
	}
	return sp
}

// eventSymbols replaces manifest event symbols such as ProcessStart with their IDs.
func eventSymbols(vals []string, events map[string]uint16) (out []string) {
	for _, val := range vals {
		toks := strings.Split(val, `,`)
		for i, t := range toks {
			if id, ok := events[strings.ToUpper(strings.TrimSpace(t))]; ok {
				toks[i] = strconv.Itoa(int(id))
			}
		}
		out = append(out, strings.Join(toks, `,`))
	}
	return
}
