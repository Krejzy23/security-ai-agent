CREATE TABLE `asset_approvals` (
	`project_id` text PRIMARY KEY NOT NULL,
	`source_type` text NOT NULL,
	`source_reference` text NOT NULL,
	`branch` text,
	`approved_at` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE cascade
);
