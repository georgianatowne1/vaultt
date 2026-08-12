package oidc

import (
	"errors"
	"sync"
)

// Group represents an identity group.
type Group struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	MemberEntityIDs []string `json:"member_entity_ids"`
}

// OIDCHandler handles OIDC authentication and group membership updates.
type OIDCHandler struct {
	mu            sync.RWMutex
	Groups        map[string]*Group
	UserEntityMap map[string]string // maps username/sub to member_entity_id
}

// NewOIDCHandler creates a new OIDCHandler.
func NewOIDCHandler() *OIDCHandler {
	return &OIDCHandler{
		Groups:        make(map[string]*Group),
		UserEntityMap: make(map[string]string),
	}
}

// AssociateEntityToGroup associates a member entity ID to a group, ensuring uniqueness and deduplication.
func (h *OIDCHandler) AssociateEntityToGroup(groupID string, memberEntityID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	group, exists := h.Groups[groupID]
	if !exists {
		return errors.New("group not found")
	}

	seen := make(map[string]bool)
	var uniqueIDs []string
	for _, id := range group.MemberEntityIDs {
		if !seen[id] {
			seen[id] = true
			uniqueIDs = append(uniqueIDs, id)
		}
	}

	if !seen[memberEntityID] {
		uniqueIDs = append(uniqueIDs, memberEntityID)
	}

	group.MemberEntityIDs = uniqueIDs
	return nil
}

// UpdateGroupMemberships updates the group's member entity IDs, ensuring uniqueness and deduplication.
func (h *OIDCHandler) UpdateGroupMemberships(groupID string, memberEntityID string) error {
	return h.AssociateEntityToGroup(groupID, memberEntityID)
}

// LoginCallback simulates the OIDC login callback flow.
func (h *OIDCHandler) LoginCallback(username string, targetGroupID string) error {
	h.mu.RLock()
	entityID, exists := h.UserEntityMap[username]
	h.mu.RUnlock()

	if !exists {
		return errors.New("user entity not found")
	}

	return h.UpdateGroupMemberships(targetGroupID, entityID)
}