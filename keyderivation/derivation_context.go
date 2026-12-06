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

package keyderivation

import (
	"github.com/tink-crypto/tink-go/v2/keyderivation/internal/keyderiver"
	"github.com/tink-crypto/tink-go/v2/keyset"
)

// DerivationContext identifies a derivation purpose, key type, version, and
// caller-supplied context.
//
// All fields are bound into the PRF input. Version allows a new derivation
// domain to be introduced without invalidating derivations from older
// versions.
type DerivationContext = keyderiver.DerivationContext

// DerivationFingerprint identifies derived key material without exposing it.
type DerivationFingerprint = keyderiver.DerivationFingerprint

// DerivationTable records purpose -> context -> derived result and detects
// context conflicts and key material collisions.
type DerivationTable = keyderiver.DerivationTable

// ContextualKeyDeriver derives keys from domain-separated contexts.
type ContextualKeyDeriver = keyderiver.ContextualKeyDeriver

// ContextDeriver is an alias for a deriver that supports both salt-only and
// context-aware keyset derivation.
type ContextDeriver = Deriver

var (
	// ErrContextConflict is returned when one context maps to two different
	// derived results.
	ErrContextConflict = keyderiver.ErrContextConflict
	// ErrResultCollision is returned when one derived result is reused in two
	// different contexts.
	ErrResultCollision = keyderiver.ErrResultCollision
)

// NewDerivationContext returns a context with a defensive copy of context.
func NewDerivationContext(purpose, keyType string, version uint32, context []byte) DerivationContext {
	return keyderiver.NewDerivationContext(purpose, keyType, version, context)
}

// NewDerivationTable returns an empty derivation table.
func NewDerivationTable() *DerivationTable {
	return keyderiver.NewDerivationTable()
}

// NewWithContext creates a context-aware deriver with the global registry.
func NewWithContext(handle *keyset.Handle) (Deriver, error) {
	return New(handle)
}

// NewContextual creates a context-aware deriver with the global registry.
func NewContextual(handle *keyset.Handle) (Deriver, error) {
	return New(handle)
}

// NewContextDeriver creates a context-aware deriver with the global registry.
func NewContextDeriver(handle *keyset.Handle) (Deriver, error) {
	return New(handle)
}

// NewContextualWithConfig creates a context-aware deriver with the provided
// configuration.
func NewContextualWithConfig(handle *keyset.Handle, config keyset.PrimitivesConfig) (Deriver, error) {
	return NewWithConfig(handle, config)
}

// NewWithContextAndConfig creates a context-aware deriver with the provided
// configuration.
func NewWithContextAndConfig(handle *keyset.Handle, config keyset.PrimitivesConfig) (Deriver, error) {
	return NewWithConfig(handle, config)
}

// DeriveKeysetWithContext derives a keyset for ctx using a fresh deriver.
//
// Callers that need conflict detection across multiple derivations should use
// a Deriver returned by New and call its DeriveKeysetWithContext method.
func DeriveKeysetWithContext(handle *keyset.Handle, ctx DerivationContext) (*keyset.Handle, error) {
	deriver, err := New(handle)
	if err != nil {
		return nil, err
	}
	return deriver.DeriveKeysetWithContext(ctx)
}
