// Policy for the Workload Authorization Grant demo.
//
// The token does the narrowing first: its capabilities come from the [[wag_issuers]] entry's
// ceiling and the request. This file then says who may do what. Cedar denies by default.

// Any workload of the WIP may read.
@id("read")
permit(principal, action == Action::"db/query", resource);

// Only workloads whose grant says they are on the databases team may create tables. The roles
// come from the grant's `roles` claim ([[wag_issuers]] attribute_claims). A policy that reads
// an attribute should also check who said it, since another WIP's `roles` need not mean the
// same. run.sh replaces the mock WIP's URL below with the one it started.
@id("databases_team_writes")
permit(principal, action == Action::"db/create_table", resource)
when {
  context.originating_user.issuer == "http://127.0.0.1:19002" &&
  context.originating_user.attributes has roles &&
  context.originating_user.attributes.roles.contains("databases-team")
};
