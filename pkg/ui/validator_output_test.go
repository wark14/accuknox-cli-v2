// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package ui

import (
	"strings"
	"testing"
)

func TestSummarizeValidatorOutputDropsEchoedBOM(t *testing.T) {
	raw := "Validating JSON BOM...\r\nValidation failed:\r\nSome properties did not match the required schema\r\n" +
		"http://cyclonedx.org/schema/bom-1.6.schema.json#\r\nOn instance: :\r\n{\r\n  \"bomFormat\": \"CycloneDX\",\r\n" +
		"  \"components\": [\r\n    {\"name\": \"a\"}\r\n  ],\r\n  \"dependencies\": null\r\n}\r\n" +
		"Value is \"null\" but should be \"array\"\r\nhttp://cyclonedx.org/schema/bom-1.6.schema.json#/properties/dependencies\r\n" +
		"On instance: /dependencies:\r\n\r\nBOM is not valid.\r\n"
	got := summarizeValidatorOutput(raw)
	if strings.Contains(got, "bomFormat") || strings.Contains(got, "components") {
		t.Fatalf("echoed BOM leaked into output:\n%s", got)
	}
	for _, want := range []string{"Validation failed:", "Value is \"null\" but should be \"array\"", "BOM is not valid."} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if len(strings.Split(got, "\n")) > 10 {
		t.Errorf("summary too long:\n%s", got)
	}
}
