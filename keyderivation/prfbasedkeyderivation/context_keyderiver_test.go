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

package prfbasedkeyderivation_test

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/tink-crypto/tink-go/v2/internal/internalapi"
	"github.com/tink-crypto/tink-go/v2/keyderivation/internal/keyderiver"
	"github.com/tink-crypto/tink-go/v2/keyderivation/prfbasedkeyderivation"
)

func mustCreateContextualDeriver(t *testing.T) keyderiver.ContextualKeyDeriver {
	t.Helper()
	keyDerivationKey, _ := mustCreateKeys(t)
	deriver, err := prfbasedkeyderivation.NewKeyDeriver(keyDerivationKey, internalapi.Token{})
	if err != nil {
		t.Fatalf("prfbasedkeyderivation.NewKeyDeriver() err = %v, want nil", err)
	}
	return deriver
}

func TestDeriveKeyWithContext_Edges(t *testing.T) {
	deriver := mustCreateContextualDeriver(t)
	base := keyderiver.NewDerivationContext("encryption", "AES128_GCM", 1, nil)

	gotNil, err := deriver.DeriveKeyWithContext(base)
	if err != nil {
		t.Fatalf("DeriveKeyWithContext() err = %v, want nil", err)
	}
	empty := base
	empty.Context = []byte{}
	gotEmpty, err := deriver.DeriveKeyWithContext(empty)
	if err != nil {
		t.Fatalf("DeriveKeyWithContext() with empty context err = %v, want nil", err)
	}
	if !gotNil.Equal(gotEmpty) {
		t.Fatal("empty context and nil context produced different keys")
	}

	differentPurpose := base
	differentPurpose.Purpose = "authentication"
	gotDifferentPurpose, err := deriver.DeriveKeyWithContext(differentPurpose)
	if err != nil {
		t.Fatalf("DeriveKeyWithContext() with different purpose err = %v, want nil", err)
	}
	if gotNil.Equal(gotDifferentPurpose) {
		t.Fatal("same context bytes in different purposes produced the same key")
	}

	differentType := base
	differentType.KeyType = "AES256_GCM"
	gotDifferentType, err := deriver.DeriveKeyWithContext(differentType)
	if err != nil {
		t.Fatalf("DeriveKeyWithContext() with different key type err = %v, want nil", err)
	}
	if gotNil.Equal(gotDifferentType) {
		t.Fatal("same context bytes with different key types produced the same key")
	}

	nextVersion := base
	nextVersion.Version = 2
	gotNextVersion, err := deriver.DeriveKeyWithContext(nextVersion)
	if err != nil {
		t.Fatalf("DeriveKeyWithContext() after version upgrade err = %v, want nil", err)
	}
	if gotNil.Equal(gotNextVersion) {
		t.Fatal("version upgrade did not change derived key material")
	}
	gotOldAgain, err := deriver.DeriveKeyWithContext(base)
	if err != nil {
		t.Fatalf("DeriveKeyWithContext() with old context err = %v, want nil", err)
	}
	if !gotNil.Equal(gotOldAgain) {
		t.Fatal("old context changed after a version upgrade")
	}
}

func TestDeriveKeyWithContext_100KPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance test in short mode")
	}
	if raceDetectorEnabled {
		t.Skip("skipping performance test with the race detector enabled")
	}
	deriver := mustCreateContextualDeriver(t)
	const iterations = 100000
	contextBytes := make([]byte, 8)

	start := time.Now()
	for i := 0; i < iterations; i++ {
		binary.BigEndian.PutUint64(contextBytes, uint64(i))
		ctx := keyderiver.NewDerivationContext("performance-test", "AES128_GCM", 1, contextBytes)
		if _, err := deriver.DeriveKeyWithContext(ctx); err != nil {
			t.Fatalf("DeriveKeyWithContext(%d) err = %v, want nil", i, err)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("100000 derivations took %v, want <= 2s", elapsed)
	}
	t.Logf("100000 derivations took %v", elapsed)
}
