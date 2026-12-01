# Engram settings

Each heading is a settings key path. The Settings page shows a one-line summary
for each setting; this file has the full explanation.

## workerUrl

The address of the cloud backup service this computer uploads to. Leave it
empty to turn cloud backup off; local backups, restores and agent moves keep
working.

The address must use HTTPS. The only exception is plain HTTP to an exact
loopback host (`127.0.0.1`, `[::1]` or `localhost`), which is meant for local
testing.

## meteredUploadOptin

Whether scheduled uploads may run while this computer is on a metered network,
such as a phone hotspot. When it is off, backups are still captured locally
and upload once the computer is on an unmetered network.

## restoreKinds

The restore kinds this computer knows and, for each, the modules that take
part in that restore, in the order they restore. Each participant may name the
artifact paths it owns and a source path; both are relative path templates and
may contain `{id}`.
