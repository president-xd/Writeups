# Ancestry Service technical handoff

The service has four independently deployed components: revision registry, migration broker, evidence reviewer and recovery consumer. A revision capability is supposed to identify both its resource and permitted action. Imported successor revisions must be connected to the authenticated parent. Review evidence is passed to the recovery consumer as a signed proof. The public registry is the authoritative source of revision and edge identifiers.

The flag is available only from the running team instance. The supplied files contain no instance secret. All services and data are fictional and local to the instance.
