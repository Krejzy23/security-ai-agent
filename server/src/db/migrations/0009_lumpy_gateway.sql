CREATE TABLE `ci_run_imports` (
	`id` text PRIMARY KEY NOT NULL,
	`project_id` text NOT NULL,
	`run_id` text NOT NULL,
	`run_attempt` text NOT NULL,
	`imported_at` text NOT NULL,
	`result` text NOT NULL,
	FOREIGN KEY (`project_id`) REFERENCES `projects`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE UNIQUE INDEX `ci_import_run_idx` ON `ci_run_imports` (`project_id`,`run_id`,`run_attempt`);--> statement-breakpoint
CREATE INDEX `ci_import_history_idx` ON `ci_run_imports` (`project_id`,`imported_at`);