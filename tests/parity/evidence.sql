-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 CARLOS Contributors
-- Compare the complete ordered migration history, not just the latest version.
SELECT version,script,checksum,success FROM carlos.flyway_schema_history ORDER BY installed_rank;
SELECT COUNT(*) FROM drugref2._carlos_seed_complete;
SELECT COUNT(*) FROM drugref2.cd_drug_product;
SELECT COUNT(*) FROM drugref2.cd_drug_search;
SELECT table_name,engine FROM information_schema.tables WHERE table_schema='drugref2' ORDER BY table_name;
SELECT table_name,privilege_type FROM information_schema.table_privileges WHERE grantee LIKE '%carlos_report%' ORDER BY 1,2;
SELECT table_name,column_name,privilege_type FROM information_schema.column_privileges WHERE grantee LIKE '%carlos_report%' ORDER BY 1,2,3;
SELECT COUNT(*) FROM carlos.security WHERE user_name='carlosdoc' AND LENGTH(pin)=4 AND password LIKE '{bcrypt}%';
