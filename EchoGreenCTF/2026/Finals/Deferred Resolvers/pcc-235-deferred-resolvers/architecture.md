# Deferred Resolvers technical handoff

The batch service accepts a dependency graph with project and bind operations. Each record has an id, op, alias and depends list; project also has field and bind has source. Dependencies determine execution order. The planner validates projected aliases before submitting the graph to the deferred executor. The export consumer requires a ticket and the SHA-256 of the generation descriptor serialized as UTF-8 JSON with sorted keys and no extra whitespace. This is a custom batch language, not GraphQL.

The flag is available only from the running team instance. The supplied files contain no instance secret. All services and data are fictional and local to the instance.
