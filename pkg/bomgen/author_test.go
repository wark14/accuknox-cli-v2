// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"strings"
	"testing"
)

func TestNormaliseAuthorsReplacesEngineDefault(t *testing.T) {
	in := []byte(`{"bomFormat":"CycloneDX","metadata":{"authors":[{"name":"OWASP Foundation","url":["https://owasp.org"]}]}}`)
	out := string(NormaliseAuthors(in, "AccuKnox"))
	if strings.Contains(out, "OWASP") || !strings.Contains(out, `"name": "AccuKnox"`) {
		t.Errorf("author not replaced: %s", out)
	}
}

func TestNormaliseAuthorsKeepsRealAuthor(t *testing.T) {
	in := []byte(`{"bomFormat":"CycloneDX","metadata":{"authors":[{"name":"OWASP Foundation"},{"name":"Security Team"}]}}`)
	out := string(NormaliseAuthors(in, "AccuKnox"))
	authors := out[strings.Index(out, `"authors"`):]
	authors = authors[:strings.Index(authors, "]")]
	if strings.Contains(authors, "OWASP") || !strings.Contains(authors, "Security Team") || strings.Contains(authors, "AccuKnox") {
		t.Errorf("real author should be kept, engine default removed: %s", out)
	}
}

func TestNormaliseAuthorsSkipsNonCycloneDX(t *testing.T) {
	in := []byte(`{"spdxVersion":"SPDX-2.3"}`)
	if string(NormaliseAuthors(in, "AccuKnox")) != string(in) {
		t.Error("SPDX must be returned unchanged")
	}
}

func TestNormaliseAuthorsRebrandsToolMetadata(t *testing.T) {
	in := []byte(`{"bomFormat":"CycloneDX","metadata":{"tools":{"components":[{"group":"@cyclonedx","name":"cdxgen","publisher":"OWASP Foundation"}]}},"annotations":[{"annotator":{"component":{"authors":[{"name":"OWASP Foundation"}]}}}]}`)
	out := string(NormaliseAuthors(in, "AccuKnox"))
	for _, bad := range []string{"OWASP", "cdxgen", "@cyclonedx"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q still present: %s", bad, out)
		}
	}
	if !strings.Contains(out, `"publisher": "AccuKnox"`) {
		t.Errorf("publisher not set: %s", out)
	}
}
