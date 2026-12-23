// Package modelcommand implements the shared /model command for chat connectors.
package modelcommand

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	api "github.com/orpheus-agents/orpheus/client"
)

// InFamily reports whether name is the base profile or one of its provisioned variants.
// Unrelated profiles can have different credentials and are never offered.
func InFamily(base, name string) bool {
	return base != "" && (name == base || strings.HasPrefix(name, base+"--"))
}

// Select returns the selected profile and reply, or an empty profile and a catalog hint.
func Select(items []api.Profile, base, current string, args []string) (profile, message string) {
	return selectProfile(items, base, current, args, 0)
}

// SelectGPT limits the displayed GPT versions. Manual choices are still
// matched against all provisioned profiles for this workflow.
func SelectGPT(items []api.Profile, base, current string, args []string, minimumMajor int) (string, string) {
	return selectProfile(items, base, current, args, minimumMajor)
}

func selectProfile(items []api.Profile, base, current string, args []string, minimumMajor int) (profile, message string) {
	var options []string
	var hiddenChoice bool
	active := "не настроена"
	for _, p := range items {
		if !InFamily(base, p.Name) || p.Model == nil || *p.Model == "" {
			continue
		}
		effort := "default"
		if p.Codex.Effort != nil {
			effort = string(*p.Codex.Effort)
		}
		choice := *p.Model + " " + effort
		hidden := false
		model := strings.ToLower(*p.Model)
		if minimumMajor > 0 && strings.HasPrefix(model, "gpt-") {
			version := gptVersion.FindStringSubmatch(model)
			if version == nil {
				continue
			}
			major, err := strconv.Atoi(version[1])
			if err != nil {
				continue
			}
			hidden = major < minimumMajor
		}
		if !hidden {
			options = append(options, choice)
		}
		if p.Name == current {
			active = choice
			if hidden {
				active = "скрыта"
			}
		}
		if len(args) == 2 && args[0] == *p.Model && args[1] == effort && (profile == "" || p.Name == base) {
			profile, hiddenChoice = p.Name, hidden
		}
	}
	if hiddenChoice {
		return profile, "Модель изменится со следующего задания в этом чате."
	}
	if profile != "" {
		if minimumMajor == 0 {
			return profile, "Для новых разговоров в этом чате установлено: " + strings.Join(args, " ")
		}
		return profile, "Со следующего задания в этом чате использую " + strings.Join(args, " ")
	}
	if len(options) == 0 {
		return "", "В списке нет моделей для отображения."
	}
	slices.Sort(options)
	hint := "Текущая настройка: " + active + ". Доступные сочетания модели и усилия:\n" + strings.Join(slices.Compact(options), "\n") + "\nФормат: /model <модель> <усилие>."
	if len(args) != 0 {
		hint = "Такого сочетания нет. " + hint
	}
	return "", hint
}

var gptVersion = regexp.MustCompile(`^gpt-([1-9][0-9]*)(?:[.][0-9]+)?(?:-[a-zA-Z0-9][a-zA-Z0-9._-]*)?$`)
