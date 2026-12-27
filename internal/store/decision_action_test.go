package store

import (
	"strings"
	"testing"
)

func TestDecisionAction(t *testing.T) {
	op := strings.Repeat("a", 64)
	for code, want := range map[string]string{"edit_order:42": "Изменить заказ №42", "delete_ticket:223": "Удалить обращение №223", "edit_customer:72": "Изменить клиента №72", "edit_issue:10": "Изменить задачу №10", "delete_task:8": "Удалить задачу №8"} {
		got, err := decisionAction("source", "tool", op, &code)
		if err != nil || got != want+" · source · tool · "+op[:16] {
			t.Fatalf("unexpected action %q: %v", got, err)
		}
	}
	for _, code := range []string{"", "edit_order:0", "edit_order:42\n", "edit_order:42 private", "delete_issue:-21", "unknown:1", "edit_order:099"} {
		if got, err := decisionAction("source", "tool", op, &code); err == nil || got != "" {
			t.Fatal("untrusted label")
		}
	}
}
