CREATE TABLE `asset_risks` (
	`project_id` text PRIMARY KEY NOT NULL,
	`criticality` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action,
	CONSTRAINT "asset_risk_criticality" CHECK("asset_risks"."criticality" in ('low','normal','high','critical'))
);
--> statement-breakpoint
CREATE TABLE `vulnerability_workflow_events` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`vulnerability_id` text NOT NULL,
	`previous` text,
	`current` text NOT NULL,
	`reason` text NOT NULL,
	`created_at` text NOT NULL,
	FOREIGN KEY (`vulnerability_id`) REFERENCES `vulnerability_workflows`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE INDEX `vulnerability_events_idx` ON `vulnerability_workflow_events` (`vulnerability_id`,`id`);--> statement-breakpoint
ALTER TABLE `findings` ADD `cvss_score` real;--> statement-breakpoint
ALTER TABLE `findings` ADD `cvss_vector` text;--> statement-breakpoint
ALTER TABLE `vulnerability_workflows` ADD `due_date` text;--> statement-breakpoint
INSERT INTO vulnerability_workflow_events (vulnerability_id, previous, current, reason, created_at)
SELECT id, NULL, json_object('status', status, 'priority', priority, 'assignee', assignee, 'note', note, 'dueDate', NULL, 'updatedAt', updated_at), 'Imported existing workflow', updated_at FROM vulnerability_workflows;
