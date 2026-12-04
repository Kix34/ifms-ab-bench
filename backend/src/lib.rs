//! IFMS backend: modular monolith (Tokio + Tonic + SQLx + PostgreSQL).

pub mod app;
pub mod common;
pub mod config;
pub mod database;
pub mod files;
pub mod health;
pub mod mail;
pub mod security;

// Business modules. Boundaries are fixed now; logic is added in later milestones.
pub mod audit;
pub mod auth;
pub mod inventory;
// Intentionally insecure demonstration code; compiled only with the `vuln-lab` feature.
#[cfg(feature = "vuln-lab")]
pub mod lab;
pub mod orders;
pub mod organizations;
pub mod products;
pub mod users;
pub mod warehouses;

/// Generated Protocol Buffers / gRPC code.
pub mod proto {
    pub mod v1 {
        tonic::include_proto!("ifms.v1");
    }
}
