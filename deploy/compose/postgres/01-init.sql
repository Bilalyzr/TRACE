-- Initialize TRACE Core Zone PostgreSQL extensions and databases
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Additional databases for Core Zone platform services
CREATE DATABASE temporal;
CREATE DATABASE temporal_visibility;
CREATE DATABASE keycloak;
CREATE DATABASE langfuse;
