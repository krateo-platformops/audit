package audit

// The corpus of the differential tests draws its keys from Keys() minus diffGroupKeys (v20_diff_gen_test.go),
// the list of every key added after v0.23.0, so that a new key does not shift the draws and make every older
// comparison read other records. A maintainer who adds a key to the schema adds it to diffGroupKeys in the same
// change. This test says so when it was forgotten.

import (
	"slices"
	"testing"
)

// diffKeysOfV0230 are the keys the corpus draws from, as they were in v0.23.0, with the four keys that have
// a constant of their own (diffApproverKey, diffMembershipKey, diffCRMKey, diffClientKey). It does not grow.
var diffKeysOfV0230 = []string{
	"event.name", "krateo.audit.schema_version", "user.name", "user.roles", "krateo.audit.actor_class", "krateo.audit.on_behalf_of.user.name",
	"krateo.audit.delegation", "krateo.audit.impersonated_user.name", "krateo.audit.impersonated_user.roles", "krateo.audit.affected_user.name",
	"krateo.audit.identity.claim", "krateo.action", "krateo.audit.verb", "http.request.method", "http.request.method_original", "krateo.audit.dry_run",
	"krateo.audit.outcome", "krateo.audit.denial_reason", "krateo.audit.check_result", "krateo.audit.authorization_key", "krateo.audit.token.audience",
	"http.response.status_code", "krateo.audit.preview", "krateo.audit.object_ref.api_group", "krateo.audit.object_ref.api_version",
	"krateo.audit.object_ref.resource", "krateo.audit.object_ref.subresource", "krateo.audit.object_ref.name", "krateo.audit.object_ref.container",
	"k8s.namespace.name", "krateo.audit.object_ref.kind", "krateo.audit.object_ref.uid", "krateo.audit.object_ref.resource_version",
	"krateo.audit.object_ref.generation", "krateo.audit.object_ref.content_sha256", "krateo.audit.cause_ref.api_group",
	"krateo.audit.cause_ref.api_version", "krateo.audit.cause_ref.resource", "krateo.audit.cause_ref.namespace", "krateo.audit.cause_ref.name",
	"krateo.audit.cause_ref.uid", "krateo.audit.cause_ref.generation", "server.address", "url.path", "krateo.audit.endpoint_ref.namespace",
	"krateo.audit.endpoint_ref.name", "krateo.request.uri", "krateo.request.source_ips", "user_agent.original",
	"krateo.request.received_time_unix_nano", "session.id", "krateo.restaction.namespace", "krateo.restaction.name", "krateo.restaction.stage",
	"krateo.audit.incomplete", "krateo.audit.no_trace_context", "krateo.audit.gateway.route", "krateo.audit.gateway.mcp_tool",
	"krateo.audit.asserted.agent_host", "krateo.audit.client.source", "krateo.audit.client.agent_session_id", "krateo.audit.client.confirmation_id",
	"krateo.audit.client.confirmed_set.count", "krateo.audit.client.confirmed_set.irreversible", "krateo.audit.client.confirmed_set.sha256",
	"krateo.audit.client.confirmed_set.op", "krateo.audit.client.requested_at", "krateo.audit.client.rejected", "krateo.audit.request_id",
	"krateo.audit.record_phase", "krateo.audit.duration_ms", "krateo.audit.pam.session_id", "krateo.audit.pam.grant_id",
	"krateo.audit.content.object_key", "krateo.audit.content.sha256", "krateo.audit.content.bytes.stdin", "krateo.audit.content.bytes.stdout",
	"krateo.audit.content.bytes.stderr", "krateo.audit.content.bytes.forward", "krateo.audit.content.capture", "outcome", "enduser.id",
	"k8s.resource.group", "k8s.resource.version", "k8s.resource.resource", "k8s.resource.subresource", "k8s.resource.kind", "k8s.resource.name",
	"k8s.object.uid", "k8s.object.generation", "k8s.object.resource_version",
	diffApproverKey, diffMembershipKey, diffCRMKey, diffClientKey,
}

func TestDifferential_EveryKeyIsInTheDrawListOrInDiffGroupKeys(t *testing.T) {
	for _, k := range Keys() {
		if !slices.Contains(diffKeysOfV0230, k.Name) && !slices.Contains(diffGroupKeys, k.Name) {
			t.Errorf("the key %q is in the schema but in neither diffKeysOfV0230 nor diffGroupKeys: add the new key to diffGroupKeys in v20_diff_gen_test.go, or every comparison with an older release reads other records", k.Name)
		}
	}
}
