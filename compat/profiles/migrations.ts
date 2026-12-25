import type { Profile } from "../harness/profile.js";
import { mappingProfile } from "./mappings.js";

/// Migrations scenario profile: renamed PostgreSQL schema/tables/columns,
/// additional hidden/public fields and database-backed rate-limit storage.
export const migrationsProfile: Profile = mappingProfile("text", "renamed");

export default migrationsProfile;
