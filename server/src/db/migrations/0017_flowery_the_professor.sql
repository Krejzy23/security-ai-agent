CREATE TABLE `dependency_snapshots` (
	`scan_id` text PRIMARY KEY NOT NULL,
	`inventory` text NOT NULL,
	FOREIGN KEY (`scan_id`) REFERENCES `scans`(`id`) ON UPDATE no action ON DELETE cascade
);
