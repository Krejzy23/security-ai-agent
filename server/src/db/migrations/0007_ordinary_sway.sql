CREATE TABLE `cve_monitor_runs` (
	`id` text PRIMARY KEY NOT NULL,
	`schedule_id` text NOT NULL,
	`scan_id` text,
	`status` text NOT NULL,
	`consent_at` text NOT NULL,
	`started_at` text NOT NULL,
	`finished_at` text,
	`cve_count` integer,
	`new_count` integer,
	`error` text,
	FOREIGN KEY (`schedule_id`) REFERENCES `cve_schedules`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "cve_run_status" CHECK("cve_monitor_runs"."status" in ('starting','queued','running','completed','failed','cancelled'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `cve_run_scan_idx` ON `cve_monitor_runs` (`scan_id`);--> statement-breakpoint
CREATE INDEX `cve_run_schedule_idx` ON `cve_monitor_runs` (`schedule_id`,`started_at`);--> statement-breakpoint
CREATE TABLE `cve_observations` (
	`id` text PRIMARY KEY NOT NULL,
	`schedule_id` text NOT NULL,
	`monitor_run_id` text,
	`cve` text NOT NULL,
	`package_name` text NOT NULL,
	`package_version` text,
	`severity` text NOT NULL,
	`first_seen` text NOT NULL,
	`alerted` integer NOT NULL,
	`read_at` text,
	FOREIGN KEY (`schedule_id`) REFERENCES `cve_schedules`(`id`) ON UPDATE no action ON DELETE no action,
	FOREIGN KEY (`monitor_run_id`) REFERENCES `cve_monitor_runs`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE UNIQUE INDEX `cve_observation_identity_idx` ON `cve_observations` (`schedule_id`,`cve`,`package_name`);--> statement-breakpoint
CREATE INDEX `cve_observation_alert_idx` ON `cve_observations` (`alerted`,`read_at`,`first_seen`);--> statement-breakpoint
CREATE TABLE `cve_schedules` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`branch` text NOT NULL,
	`source_reference` text NOT NULL,
	`interval_hours` integer NOT NULL,
	`enabled` integer NOT NULL,
	`github_consent` integer NOT NULL,
	`consent_at` text NOT NULL,
	`next_run_at` text,
	`created_at` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "cve_schedule_interval" CHECK("cve_schedules"."interval_hours" in (6,24,168))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `cve_schedule_scope_idx` ON `cve_schedules` (`project_id`,`branch`);--> statement-breakpoint
CREATE INDEX `cve_schedule_due_idx` ON `cve_schedules` (`enabled`,`next_run_at`);