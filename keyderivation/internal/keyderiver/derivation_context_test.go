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
	"errors"
	"fmt"
	"testing"
)

func TestDomainSeparatedInfoIsUnambiguous(t *testing.T) {
	c1 := NewDerivationContext("ab", "c", 1, nil)
	c2 := NewDerivationContext("a", "bc", 1, nil)
	if got, want := string(c1.DomainSeparatedInfo()), string(c2.DomainSeparatedInfo()); got == want {
		t.Fatal("DomainSeparatedInfo() collided for different contexts")
	}

	c3 := DerivationContext{Purpose: "p", KeyType: "k", Version: 1, Context: []byte("context")}
	c4 := c3
	c4.Context = append([]byte(nil), c3.Context...)
	if !c3.Equal(c4) {
		t.Fatal("Equal() = false for equal contexts")
	}
}

func TestDerivationTable(t *testing.T) {
	table := NewDerivationTable()
	ctx := NewDerivationContext("encryption", "AES128_GCM", 1, nil)
	fingerprint := DerivationFingerprint{1}

	if got, ok := table.CheckBefore(ctx); ok {
		t.Fatalf("CheckBefore() = %v, true before any derivation, want nil, false", got)
	}
	if _, err := table.CheckAfter(ctx, "first", fingerprint); err != nil {
		t.Fatalf("CheckAfter() err = %v, want nil", err)
	}
	if got, ok := table.CheckBefore(ctx); !ok || got != "first" {
		t.Fatalf("CheckBefore() = %v, %v, want first, true", got, ok)
	}
	if got, err := table.CheckAfter(ctx, "second", fingerprint); err != nil || got != "first" {
		t.Fatalf("CheckAfter() = %v, %v, want first, nil", got, err)
	}

	conflictingFingerprint := DerivationFingerprint{2}
	if _, err := table.CheckAfter(ctx, "second", conflictingFingerprint); !errors.Is(err, ErrContextConflict) {
		t.Fatalf("CheckAfter() err = %v, want ErrContextConflict", err)
	}

	otherPurpose := ctx
	otherPurpose.Purpose = "authentication"
	if _, err := table.CheckAfter(otherPurpose, "other result", fingerprint); !errors.Is(err, ErrResultCollision) {
		t.Fatalf("CheckAfter() err = %v, want ErrResultCollision", err)
	}

	emptyContext := NewDerivationContext("empty", "key", 1, nil)
	emptyContextFingerprint := DerivationFingerprint{3}
	if _, err := table.CheckAfter(emptyContext, "empty result", emptyContextFingerprint); err != nil {
		t.Fatalf("CheckAfter() with empty context err = %v, want nil", err)
	}

	nextVersion := ctx
	nextVersion.Version = 2
	nextVersionFingerprint := DerivationFingerprint{4}
	if _, err := table.CheckAfter(nextVersion, "upgraded", nextVersionFingerprint); err != nil {
		t.Fatalf("CheckAfter() with upgraded version err = %v, want nil", err)
	}
	if got, ok := table.CheckBefore(ctx); !ok || got != "first" {
		t.Fatalf("old context after version upgrade = %v, %v, want first, true", got, ok)
	}

	if got, want := table.Len(), 3; got != want {
		t.Errorf("Len() = %d, want %d", got, want)
	}
	table.Reset()
	if got := table.Len(); got != 0 {
		t.Errorf("Len() after Reset() = %d, want 0", got)
	}
}

func TestDerivationTableConcurrent(t *testing.T) {
	table := NewDerivationTable()
	const goroutines = 16
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		go func(i int) {
			ctx := NewDerivationContext("purpose", "key-type", 1, []byte(fmt.Sprintf("context-%d", i)))
			_, err := table.CheckAfter(ctx, i, DerivationFingerprint{byte(i)})
			errs <- err
		}(i)
	}
	for i := 0; i < goroutines; i++ {
		if err := <-errs; err != nil {
			t.Errorf("CheckAfter() err = %v, want nil", err)
		}
	}
}
