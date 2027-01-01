package azure

import (
	"context"
	"slices"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	alertVersion   = "2020-10-01"
	pricingVersion = "2024-01-01"
)

// logCategories are the activity log categories worth keeping.
var logCategories = []string{"Administrative", "Alert", "Policy", "Security"}

// sensitiveChanges are the operations someone should hear about.
var sensitiveChanges = []string{
	"Microsoft.Authorization/policyAssignments/write",
	"Microsoft.Authorization/roleAssignments/write",
	"Microsoft.KeyVault/vaults/delete",
	"Microsoft.Network/networkSecurityGroups/delete",
	"Microsoft.Network/networkSecurityGroups/write",
	"Microsoft.Network/publicIPAddresses/write",
	"Microsoft.Sql/servers/firewallRules/write",
}

// defenderPlans are the plans that are current and cover what Kestrel reads.
var defenderPlans = []string{"AppServices", "Arm", "Containers", "CosmosDbs", "KeyVaults",
	"OpenSourceRelationalDatabases", "SqlServers", "SqlServerVirtualMachines", "StorageAccounts", "VirtualMachines"}

type alertCondition struct {
	Field  string           `json:"field"`
	Equals string           `json:"equals"`
	AnyOf  []alertCondition `json:"anyOf"`
}

type alertProps struct {
	Enabled   *bool    `json:"enabled"`
	Scopes    []string `json:"scopes"`
	Condition struct {
		AllOf []alertCondition `json:"allOf"`
	} `json:"condition"`
	Actions struct {
		Groups []struct {
			ID string `json:"actionGroupId"`
		} `json:"actionGroups"`
	} `json:"actions"`
}

// alerted returns the sensitive operations an alert tells someone about. An
// alert narrowed to a level, a status or a resource group does not count.
func alerted(a alertProps, subscription string) []string {
	if !or(a.Enabled, true) || len(a.Actions.Groups) == 0 ||
		!slices.ContainsFunc(a.Scopes, func(s string) bool { return strings.EqualFold(s, "/subscriptions/"+subscription) }) {
		return nil
	}
	covered := sensitiveChanges
	administrative := false
	for _, c := range a.Condition.AllOf {
		choices := c.AnyOf
		if len(choices) == 0 {
			choices = []alertCondition{c}
		}
		switch {
		case strings.EqualFold(c.Field, "category"):
			administrative = strings.EqualFold(c.Equals, "Administrative")
		case slices.ContainsFunc(choices, func(x alertCondition) bool { return !strings.EqualFold(x.Field, "operationName") }):
			return nil
		default:
			var named []string
			for _, op := range covered {
				if slices.ContainsFunc(choices, func(x alertCondition) bool { return strings.EqualFold(x.Equals, op) }) {
					named = append(named, op)
				}
			}
			covered = named
		}
	}
	if !administrative {
		return nil
	}
	return covered
}

type pricingProps struct {
	Tier string `json:"pricingTier"`
}

// logging reads what the subscription tells about itself: where the activity
// log goes, which changes raise an alert, and which Defender plans are on.
func (s *scan) logging(ctx context.Context) {
	const settingsOp = "Microsoft.Insights/diagnosticSettings/list"
	settings, err := s.diagnostics(ctx, "/subscriptions/"+s.source.ID)
	if s.gap(settingsOp, "subscriptions", s.source.ID, err) {
		kept := map[string]bool{}
		for _, setting := range settings {
			for _, l := range setting.Properties.Logs {
				if or(l.Enabled, false) {
					kept[strings.ToLower(l.Category)] = true
					if l.CategoryGroup == "allLogs" {
						for _, c := range logCategories {
							kept[strings.ToLower(c)] = true
						}
					}
				}
			}
		}
		var missing []string
		for _, c := range logCategories {
			if !kept[strings.ToLower(c)] {
				missing = append(missing, c)
			}
		}
		s.b.Set(s.account, model.PropLogging, len(kept) > 0)
		s.b.Set(s.account, model.PropAzureLogMissing, orEmpty(missing))
	}

	alerts, whole := listed[alertProps](ctx, s, "Microsoft.Insights/activityLogAlerts", alertVersion)
	if whole {
		covered := map[string]bool{}
		for _, a := range alerts {
			for _, op := range alerted(a.Properties, s.source.ID) {
				covered[op] = true
			}
		}
		var silent []string
		for _, op := range sensitiveChanges {
			if !covered[op] {
				silent = append(silent, op)
			}
		}
		s.b.Set(s.account, model.PropAzureUnalerted, orEmpty(silent))
	}

	plans, whole := listed[pricingProps](ctx, s, "Microsoft.Security/pricings", pricingVersion)
	if whole && len(plans) > 0 {
		var off []string
		for _, p := range plans {
			if slices.Contains(defenderPlans, p.Name) && strings.EqualFold(p.Properties.Tier, "Free") {
				off = append(off, p.Name)
			}
		}
		slices.Sort(off)
		s.b.Set(s.account, model.PropAzureDefenderOff, orEmpty(off))
	}
}
