//! What a module is called in the apps. Health and the overview are read by
//! people, who know "Approvals" and have never seen its id.

/// The names CortexKit's modules declare to the service, for every module that
/// can have something to back up. Asking the service would leave a sentence
/// without a name exactly when a module is switched off.
const NAMES: &[(&str, &str)] = &[
    ("aft", "Agent Foundational Toolkit"),
    ("astrocyte", "Spending Tracker"),
    ("basal", "Automations"),
    ("broca", "Model Runner"),
    ("callosum", "Connected Devices"),
    ("cerebellum", "Browser and Computer Use"),
    ("cingulate", "Approvals"),
    ("ckbus", "Message Bus"),
    ("claustrum", "Credential Vault"),
    ("colliculus", "Voice and Media"),
    ("engram", "Backup and Restore"),
    ("entorhinal", "Fonsos and Projects"),
    ("fusiform", "Model Catalog"),
    ("insula", "Usage Limits"),
    ("magic-context", "Context and Memory Manager"),
    ("motor", "Remote Builds"),
    ("nats-hub", "Message Bus Hub"),
    ("occipital", "Chat Views"),
    ("plexus", "Service Connections"),
    ("prefrontal", "Agent Coordination"),
    ("striatum", "AI Model Routing"),
    ("synapse", "Local AI Engine"),
    ("thalamus-harness", "Third-Party Harnesses"),
    ("wernicke", "Chat Bots"),
];

/// The id itself for a module that isn't one of CortexKit's own.
pub(crate) fn module_name(id: &str) -> &str {
    NAMES
        .iter()
        .find(|(known, _)| *known == id)
        .map_or(id, |(_, name)| name)
}
