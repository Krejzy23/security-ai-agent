CREATE TABLE `network_captures` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`created_at` text NOT NULL,
	`primary_host` text NOT NULL,
	`requests` integer NOT NULL,
	`metrics` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `capture_project_idx` ON `network_captures` (`project_id`,`created_at`);