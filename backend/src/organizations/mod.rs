//! Organizations (tenants): Company A / Company B. Tenant identity always comes from the authenticated principal.
//!
//! Tenants are identified exclusively via the authenticated principal (`Principal::organization_id`);
//! no RPC accepts an organization id from the client.
