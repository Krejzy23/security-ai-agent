CREATE TABLE `scan_policy_bindings` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`policy_id` text NOT NULL,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`policy_id`) REFERENCES `security_policies`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE TABLE `security_gate_evaluations` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`policy_id` text NOT NULL,
	`origin` text NOT NULL,
	`evaluated_at` text NOT NULL,
	`result` text NOT NULL,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`policy_id`) REFERENCES `security_policies`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "security_gate_origin" CHECK("security_gate_evaluations"."origin" in ('automatic','manual'))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `security_gate_scan_policy_idx` ON `security_gate_evaluations` (`scan_id`,`policy_id`);--> statement-breakpoint
CREATE INDEX `security_gate_history_idx` ON `security_gate_evaluations` (`evaluated_at`);--> statement-breakpoint
CREATE TABLE `security_policies` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`version` integer NOT NULL,
	`enabled` integer NOT NULL,
	`config` text NOT NULL,
	`created_at` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "security_policy_version" CHECK("security_policies"."version" > 0)
);
--> statement-breakpoint
CREATE UNIQUE INDEX `security_policy_version_idx` ON `security_policies` (`project_id`,`version`);