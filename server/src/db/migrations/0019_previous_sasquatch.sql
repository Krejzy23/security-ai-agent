CREATE TABLE `pdf_usage` (
	`id` text PRIMARY KEY NOT NULL,
	`scan_id` text NOT NULL,
	`model` text NOT NULL,
	`approved_at` text NOT NULL,
	`finished_at` text,
	`estimated_input_tokens` integer NOT NULL,
	`max_output_tokens` integer NOT NULL,
	`input_tokens` integer,
	`output_tokens` integer,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `pdf_usage_scan_idx` ON `pdf_usage` (`scan_id`);--> statement-breakpoint
CREATE INDEX `pdf_usage_day_idx` ON `pdf_usage` (`approved_at`);