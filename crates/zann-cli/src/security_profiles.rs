use zann_core::SecurityProfileRegistry;

pub fn load_security_profiles() -> SecurityProfileRegistry {
    SecurityProfileRegistry::from_embedded_item_types()
}
