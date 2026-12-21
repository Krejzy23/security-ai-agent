CREATE TABLE `findings` (
	`id` text PRIMARY KEY NOT NULL,
	`scanner_run_id` text NOT NULL,
	`rule_id` text NOT NULL,
	`fingerprint` text NOT NULL,
	`category` text NOT NULL,
	`original_severity` text,
	`severity` text NOT NULL,
	`title` text NOT NULL,
	`description` text NOT NULL,
	`relative_path` text,
	`line` integer,
	`package_name` text,
	`package_version` text,
	`identifiers` text NOT NULL,
	`redacted_evidence` text,
	`confidence` text,
	`review_status` text DEFAULT 'unreviewed' NOT NULL,
	FOREIGN KEY (`scanner_run_id`) REFERENCES `scanner_runs`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "findings_severity" CHECK("findings"."severity" in ('critical','high','medium','low','info','unknown')),
	CONSTRAINT "findings_review_status" CHECK("findings"."review_status" in ('unreviewed','confirmed','false_positive')),
	CONSTRAINT "findings_line" CHECK("findings"."line" is null or "findings"."line" > 0)
);
--> statement-breakpoint
CREATE INDEX `findings_run_idx` ON `findings` (`scanner_run_id`);--> statement-breakpoint
CREATE INDEX `findings_fingerprint_idx` ON `findings` (`fingerprint`);--> statement-breakpoint
CREATE TABLE `projects` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`source_type` text NOT NULL,
	`source_reference` text NOT NULL,
	`created_at` text NOT NULL,
	`updated_at` text NOT NULL,
	CONSTRAINT "projects_source_type" CHECK("projects"."source_type" = 'local')
);
--> statement-breakpoint
CREATE UNIQUE INDEX `projects_source_idx` ON `projects` (`source_type`,`source_reference`);--> statement-breakpoint
CREATE TABLE `scanner_runs` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`scanner_id` text NOT NULL,
	`version` text,
	`status` text NOT NULL,
	`started_at` text,
	`finished_at` text,
	`safe_error` text,
	`summary` text,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "scanner_runs_status" CHECK("scanner_runs"."status" in ('queued','running','completed','failed','cancelled','skipped'))
);
--> statement-breakpoint
CREATE INDEX `scanner_runs_scan_idx` ON `scanner_runs` (`scan_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `scanner_runs_scan_id_idx` ON `scanner_runs` (`scan_id`,`id`);--> statement-breakpoint
CREATE TABLE `scans` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`mode` text NOT NULL,
	`status` text NOT NULL,
	`selected_scanners` text NOT NULL,
	`source_revision` text,
	`created_at` text NOT NULL,
	`started_at` text,
	`finished_at` text,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "scans_status" CHECK("scans"."status" in ('queued','running','completed','failed','cancelled'))
);
--> statement-breakpoint
CREATE INDEX `scans_project_idx` ON `scans` (`project_id`,`created_at`);