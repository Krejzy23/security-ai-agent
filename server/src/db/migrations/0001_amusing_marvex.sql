PRAGMA foreign_keys=OFF;--> statement-breakpoint
CREATE TABLE `__new_projects` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`source_type` text NOT NULL,
	`source_reference` text NOT NULL,
	`default_branch` text,
	`created_at` text NOT NULL,
	`updated_at` text NOT NULL,
	CONSTRAINT "projects_source_type" CHECK(("__new_projects"."source_type" = 'local' and "__new_projects"."default_branch" is null) or ("__new_projects"."source_type" = 'github' and "__new_projects"."default_branch" is not null))
);
--> statement-breakpoint
INSERT INTO `__new_projects`("id", "name", "source_type", "source_reference", "default_branch", "created_at", "updated_at") SELECT "id", "name", "source_type", "source_reference", NULL, "created_at", "updated_at" FROM `projects`;--> statement-breakpoint
DROP TABLE `projects`;--> statement-breakpoint
ALTER TABLE `__new_projects` RENAME TO `projects`;--> statement-breakpoint
PRAGMA foreign_keys=ON;--> statement-breakpoint
CREATE UNIQUE INDEX `projects_source_idx` ON `projects` (`source_type`,`source_reference`);--> statement-breakpoint
ALTER TABLE `scans` ADD `source_branch` text;--> statement-breakpoint
ALTER TABLE `scans` ADD `source_error` text;--> statement-breakpoint
CREATE TEMP TABLE `__appsec_fk_check` (`violations` integer NOT NULL CHECK (`violations` = 0));--> statement-breakpoint
INSERT INTO `__appsec_fk_check` SELECT count(*) FROM pragma_foreign_key_check;--> statement-breakpoint
DROP TABLE `__appsec_fk_check`;
