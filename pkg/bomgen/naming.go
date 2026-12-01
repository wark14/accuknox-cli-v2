// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package bomgen

import (
	"encoding/json"
	"reflect"
)

// NameBOM sets the name and description of a CycloneDX document's metadata
// component, which names the SBOM itself (not one of its components). An empty
// argument leaves that field as it is. Other formats are returned unchanged.
func NameBOM(doc []byte, name, description string) []byte {
	var root map[string]interface{}
	if err := json.Unmarshal(doc, &root); err != nil || root["bomFormat"] != "CycloneDX" {
		return doc
	}
	meta, _ := root["metadata"].(map[string]interface{})
	if meta == nil {
		meta = map[string]interface{}{}
		root["metadata"] = meta
	}
	comp, _ := meta["component"].(map[string]interface{})
	if comp == nil {
		comp = map[string]interface{}{"type": "application"}
		meta["component"] = comp
	}
	if name != "" {
		comp["name"] = name
	}
	if description != "" {
		comp["description"] = description
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return doc
	}
	return out
}

// MergeEnrich returns base with every non-empty field of over applied on top.
// It lets one BOM override the shared CERT-In values it needs to change.
// Boolean fields are set when either side sets them.
func MergeEnrich(base, over EnrichParams) EnrichParams {
	out := base
	ov := reflect.ValueOf(over)
	ob := reflect.ValueOf(&out).Elem()
	for i := 0; i < ov.NumField(); i++ {
		f := ov.Field(i)
		switch f.Kind() {
		case reflect.String:
			if f.String() != "" {
				ob.Field(i).SetString(f.String())
			}
		case reflect.Bool:
			if f.Bool() {
				ob.Field(i).SetBool(true)
			}
		}
	}
	return out
}
