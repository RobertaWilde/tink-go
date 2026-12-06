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

package keyderivation_test

import (
	"testing"

	"github.com/tink-crypto/tink-go/v2/aead"
	"github.com/tink-crypto/tink-go/v2/key"
	"github.com/tink-crypto/tink-go/v2/keyderivation"
	"github.com/tink-crypto/tink-go/v2/keyset"
	"github.com/tink-crypto/tink-go/v2/prf"
)

func mustKeyDeriver(t *testing.T) keyderivation.Deriver {
	t.Helper()
	template, err := keyderivation.CreatePRFBasedKeyTemplate(prf.HKDFSHA256PRFKeyTemplate(), aead.AES128GCMKeyTemplate())
	if err != nil {
		t.Fatalf("CreatePRFBasedKeyTemplate() err = %v, want nil", err)
	}
	handle, err := keyset.NewHandle(template)
	if err != nil {
		t.Fatalf("keyset.NewHandle() err = %v, want nil", err)
	}
	deriver, err := keyderivation.New(handle)
	if err != nil {
		t.Fatalf("keyderivation.New() err = %v, want nil", err)
	}
	return deriver
}

func mustDerivedKey(t *testing.T, handle *keyset.Handle) key.Key {
	t.Helper()
	if handle.Len() != 1 {
		t.Fatalf("handle.Len() = %d, want 1", handle.Len())
	}
	entry, err := handle.Entry(0)
	if err != nil {
		t.Fatalf("handle.Entry(0) err = %v, want nil", err)
	}
	return entry.Key()
}

func TestDeriveKeysetWithContext_Edges(t *testing.T) {
	deriver := mustKeyDeriver(t)
	base := keyderivation.NewDerivationContext("encryption", "AES128_GCM", 1, nil)

	gotNil, err := deriver.DeriveKeysetWithContext(base)
	if err != nil {
		t.Fatalf("DeriveKeysetWithContext() err = %v, want nil", err)
	}
	empty := base
	empty.Context = []byte{}
	gotEmpty, err := deriver.DeriveKeysetWithContext(empty)
	if err != nil {
		t.Fatalf("DeriveKeysetWithContext() with empty context err = %v, want nil", err)
	}
	if !mustDerivedKey(t, gotNil).Equal(mustDerivedKey(t, gotEmpty)) {
		t.Fatal("empty context and nil context produced different keys")
	}

	differentPurpose := base
	differentPurpose.Purpose = "authentication"
	gotDifferentPurpose, err := deriver.DeriveKeysetWithContext(differentPurpose)
	if err != nil {
		t.Fatalf("DeriveKeysetWithContext() with different purpose err = %v, want nil", err)
	}
	if mustDerivedKey(t, gotNil).Equal(mustDerivedKey(t, gotDifferentPurpose)) {
		t.Fatal("same context bytes in different purposes produced the same key")
	}

	nextVersion := base
	nextVersion.Version = 2
	gotNextVersion, err := deriver.DeriveKeysetWithContext(nextVersion)
	if err != nil {
		t.Fatalf("DeriveKeysetWithContext() after version upgrade err = %v, want nil", err)
	}
	if mustDerivedKey(t, gotNil).Equal(mustDerivedKey(t, gotNextVersion)) {
		t.Fatal("version upgrade did not change derived key material")
	}
	gotOldAgain, err := deriver.DeriveKeysetWithContext(base)
	if err != nil {
		t.Fatalf("DeriveKeysetWithContext() with old context err = %v, want nil", err)
	}
	if !mustDerivedKey(t, gotNil).Equal(mustDerivedKey(t, gotOldAgain)) {
		t.Fatal("old context changed after a version upgrade")
	}
}
