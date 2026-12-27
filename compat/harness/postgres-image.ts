export const POSTGRES_IMAGE =
  "postgres:16@sha256:8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084";

export const SHARED_PG_INFO_PATH = "/tmp/opencode/bloody-auth-shared-pg.json";

export const POSTGRES_SERVER_ARGS = [
  "postgres",
  "-c",
  "fsync=off",
  "-c",
  "synchronous_commit=off",
  "-c",
  "full_page_writes=off",
  "-c",
  "max_connections=400",
];
