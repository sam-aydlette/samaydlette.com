package policy.fixture

# METADATA
# custom:
#   id: fixture
#   category: infrastructure
#   severity: HIGH
#   ksi_ids: [KSI-SCR-MON]
violations contains v if {
	some v in input.nothing
}
