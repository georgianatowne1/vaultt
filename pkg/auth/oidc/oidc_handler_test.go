package oidc

import (
	"testing"
)

func TestOIDCLoginDeduplication(t *testing.T) {
	handler := NewOIDCHandler()

	// Setup initial group and user mapping
	groupID := "group_1"
	handler.Groups[groupID] = &Group{
		ID:              groupID,
		Name:            "Test Group",
		MemberEntityIDs: []string{},
	}

	username := "user_A"
	entityID := "entity_id_1"
	handler.UserEntityMap[username] = entityID

	// 1. Mock an OIDC login for user_A with entity_id_1.
	err := handler.LoginCallback(username, groupID)
	if err != nil {
		t.Fatalf("Expected no error on first login, got: %v", err)
	}

	// 2. Verify member_entity_ids contains ["entity_id_1"].
	group := handler.Groups[groupID]
	if len(group.MemberEntityIDs) != 1 || group.MemberEntityIDs[0] != entityID {
		t.Errorf("Expected member_entity_ids to be [%s], got: %v", entityID, group.MemberEntityIDs)
	}

	// 3. Mock a second OIDC login for user_A with entity_id_1.
	err = handler.LoginCallback(username, groupID)
	if err != nil {
		t.Fatalf("Expected no error on second login, got: %v", err)
	}

	// 4. Assert that member_entity_ids still contains only ["entity_id_1"] and its length is exactly 1.
	if len(group.MemberEntityIDs) != 1 {
		t.Errorf("Expected member_entity_ids length to be 1, got: %d (content: %v)", len(group.MemberEntityIDs), group.MemberEntityIDs)
	}
	if group.MemberEntityIDs[0] != entityID {
		t.Errorf("Expected member_entity_ids to contain only %s, got: %v", entityID, group.MemberEntityIDs)
	}
}

func TestExistingDuplicatesCleanup(t *testing.T) {
	handler := NewOIDCHandler()

	groupID := "group_1"
	// Pre-populate group with duplicate entries
	handler.Groups[groupID] = &Group{
		ID:              groupID,
		Name:            "Test Group",
		MemberEntityIDs: []string{"entity_id_1", "entity_id_2", "entity_id_1", "entity_id_3", "entity_id_2"},
	}

	username := "user_A"
	entityID := "entity_id_4"
	handler.UserEntityMap[username] = entityID

	// Login should trigger cleanup of existing duplicates and append the new entity ID
	err := handler.LoginCallback(username, groupID)
	if err != nil {
		t.Fatalf("Expected no error on login, got: %v", err)
	}

	group := handler.Groups[groupID]
	expectedIDs := []string{"entity_id_1", "entity_id_2", "entity_id_3", "entity_id_4"}

	if len(group.MemberEntityIDs) != len(expectedIDs) {
		t.Fatalf("Expected member_entity_ids length to be %d, got: %d (content: %v)", len(expectedIDs), len(group.MemberEntityIDs), group.MemberEntityIDs)
	}

	for i, id := range expectedIDs {
		if group.MemberEntityIDs[i] != id {
			t.Errorf("Expected ID at index %d to be %s, got %s", i, id, group.MemberEntityIDs[i])
		}
	}
}