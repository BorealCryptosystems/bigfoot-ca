# Badger storage shutdown limitation

Bigfoot CA runs Badger value-log compaction at startup and every minute while
the CA is running. This behavior applies to the supported Badger v1 and v2
storage drivers, including classical and MTC CA deployments.

Badger's `RunValueLogGC` call does not accept a cancellation context. Stopping
the CA prevents a new compaction pass from starting, but cannot interrupt one
that is already running. In particular, if an API or ACME HTTPS listener fails
while a Badger pass is active, coordinated shutdown and the return of that
listener error can wait for the pass to finish. No maximum shutdown duration
is established for this case. The periodic compaction remains enabled.

Operational supervision should treat a shutdown timeout during an active
Badger pass as an incomplete or uncertain shutdown, and inspect the process
and database state before restart. A timeout is not evidence that the
database has closed or that the listener failure was handled completely.
