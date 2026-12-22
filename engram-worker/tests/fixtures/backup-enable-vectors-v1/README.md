Source: CortexKit account service, tag `backup-enable-vectors-v1`, `samples.json` (`rpc` excerpt).

The account service records these `EngramUsageIngest.backupStarted` calls and replies using its real service binding and production D1 schema. Engram's test stub replays the replies; real Worker tests check the argument types and encoding and which replies stop the hourly retry.
