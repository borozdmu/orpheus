package skills

import (
	"strings"
	"testing"
)

func TestSkillManifest(t *testing.T) {
	file := `{"path":"report/SKILL.md","previous_sha256":"","content":"report"}`
	one := `{"files":[` + file + `]}`
	if files, err := Parse(one); err != nil || len(files) != 1 {
		t.Fatal(err)
	}
	for _, s := range []string{"{}", "null", one + " {}",
		`{"files":[` + file + "," + file + `]}`,
		strings.Replace(one, "report/SKILL.md", "../draft", 1),
		strings.Replace(one, "report/SKILL.md", "report//SKILL.md", 1),
		strings.Replace(one, "report/SKILL.md", "/etc/config", 1),
		strings.Replace(one, "report/SKILL.md", "report\\\\SKILL.md", 1),
		strings.Replace(one, "report/SKILL.md", ".", 1),
		strings.Replace(one, `"previous_sha256":"",`, "", 1),
		strings.Replace(one, `"previous_sha256":""`, `"previous_sha256":"bad"`, 1),
		strings.Replace(one, `"content":"report"`, `"content":null`, 1),
		strings.Replace(one, `"content":"report"`, `"content":"a\u0000"`, 1),
		strings.Replace(one, `"content"`, `"unknown"`, 1),
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
