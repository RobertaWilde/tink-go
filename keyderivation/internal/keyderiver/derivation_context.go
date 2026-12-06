// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package keyderiver

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const derivationContextDomain = "tink-prf-based-derivation-context-v1"

var (
	// ErrContextConflict is returned when one context is associated with two
	// different derivation results.
	ErrContextConflict = errors.New("keyderiver: derivation context conflict")
	// ErrResultCollision is returned when one derivation result is associated
	// with two different contexts.
	ErrResultCollision = errors.New("keyderiver: derived key material collision")
)

// DerivationContext identifies a derivation domain and the caller-supplied
// context bytes within it.
//
// Purpose, KeyType, and Version are always bound into the PRF input. Context
// is the caller-supplied varying input and may be empty.
type DerivationContext struct {
	Purpose string
	KeyType string
	Version uint32
	Context []byte
}

// NewDerivationContext returns a context with a defensive copy of context.
func NewDerivationContext(purpose, keyType string, version uint32, context []byte) DerivationContext {
	return DerivationContext{
		Purpose: purpose,
		KeyType: keyType,
		Version: version,
		Context: append([]byte(nil), context...),
	}
}

// Equal reports whether c and other identify the same derivation context.
func (c DerivationContext) Equal(other DerivationContext) bool {
	return c.Purpose == other.Purpose &&
		c.KeyType == other.KeyType &&
		c.Version == other.Version &&
		bytes.Equal(c.Context, other.Context)
}

// DomainSeparatedInfo returns the unambiguous encoding used as HKDF info.
//
// Each variable-length field is length-prefixed. This avoids collisions such
// as ("ab", "c") and ("a", "bc") producing the same input.
func (c DerivationContext) DomainSeparatedInfo() []byte {
	var out []byte
	out = append(out, derivationContextDomain...)
	out = appendLengthPrefixed(out, []byte(c.Purpose))
	out = appendLengthPrefixed(out, []byte(c.KeyType))
	out = append(out, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(out[len(out)-4:], c.Version)
	out = appendLengthPrefixed(out, c.Context)
	return out
}

func appendLengthPrefixed(dst, value []byte) []byte {
	dst = append(dst, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(dst[len(dst)-4:], uint32(len(value)))
	return append(dst, value...)
}

func (c DerivationContext) tableKey() string {
	return string(c.DomainSeparatedInfo())
}

func (c DerivationContext) clone() DerivationContext {
	c.Context = append([]byte(nil), c.Context...)
	return c
}

// DerivationFingerprint identifies the key material produced by a derivation.
type DerivationFingerprint [32]byte

type derivationRow struct {
	context     DerivationContext
	result      any
	fingerprint DerivationFingerprint
}

// DerivationTable records the purpose -> context -> result mapping and rejects
// conflicting or duplicate derivation results.
//
// It is safe for concurrent use.
type DerivationTable struct {
	byPurpose map[string]map[string]*derivationRow
	byResult  map[DerivationFingerprint]string
	mu        sync.RWMutex
}

// NewDerivationTable creates an empty derivation table.
func NewDerivationTable() *DerivationTable {
	return &DerivationTable{
		byPurpose: make(map[string]map[string]*derivationRow),
		byResult:  make(map[DerivationFingerprint]string),
	}
}

// CheckBefore returns a previously derived result for ctx, if one exists.
//
// A cached result is returned only when the complete context, including
// purpose, key type, version, and context bytes, matches.
func (t *DerivationTable) CheckBefore(ctx DerivationContext) (any, bool) {
	if t == nil {
		return nil, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	row := t.lookupLocked(ctx)
	if row == nil {
		return nil, false
	}
	return row.result, true
}

// CheckAfter records a derivation result and verifies that neither the context
// nor the result material was already used for a different derivation.
func (t *DerivationTable) CheckAfter(ctx DerivationContext, result any, fingerprint DerivationFingerprint) (any, error) {
	if t == nil {
		return nil, fmt.Errorf("keyderiver: derivation table must not be nil")
	}
	if result == nil {
		return nil, fmt.Errorf("keyderiver: derivation result must not be nil")
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	ctx = ctx.clone()
	key := ctx.tableKey()
	if rows := t.byPurpose[ctx.Purpose]; rows != nil {
		if row := rows[key]; row != nil {
			if row.fingerprint != fingerprint {
				return nil, fmt.Errorf("%w: purpose %q, key type %q, version %d", ErrContextConflict, ctx.Purpose, ctx.KeyType, ctx.Version)
			}
			return row.result, nil
		}
	}
	if existingPurpose, ok := t.byResult[fingerprint]; ok {
		return nil, fmt.Errorf("%w: purpose %q", ErrResultCollision, existingPurpose)
	}

	rows := t.byPurpose[ctx.Purpose]
	if rows == nil {
		rows = make(map[string]*derivationRow)
		t.byPurpose[ctx.Purpose] = rows
	}
	rows[key] = &derivationRow{
		context:     ctx,
		result:      result,
		fingerprint: fingerprint,
	}
	t.byResult[fingerprint] = ctx.Purpose
	return result, nil
}

// Len returns the number of recorded derivations.
func (t *DerivationTable) Len() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	n := 0
	for _, rows := range t.byPurpose {
		n += len(rows)
	}
	return n
}

// Reset removes all recorded derivations.
func (t *DerivationTable) Reset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.byPurpose = make(map[string]map[string]*derivationRow)
	t.byResult = make(map[DerivationFingerprint]string)
}

func (t *DerivationTable) lookupLocked(ctx DerivationContext) *derivationRow {
	rows := t.byPurpose[ctx.Purpose]
	if rows == nil {
		return nil
	}
	row := rows[ctx.tableKey()]
	if row == nil || !row.context.Equal(ctx) {
		return nil
	}
	return row
}
