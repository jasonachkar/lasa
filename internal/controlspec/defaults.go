package controlspec

// Default is the value the operating system or application uses when a setting
// is not configured, with the vendor document that states it. Only add an entry
// whose value you have read in that document and that holds for every supported
// version; without an entry an absent setting stays unknown.
type Default struct {
	Value  string
	Source string
}

// Defaults is keyed by control ID.
var Defaults = map[string]Default{}

const (
	// NotConfiguredDefault explains a result that rests on a vendor default.
	NotConfiguredDefault = "not configured on this host; the documented default applies: "
	// NotConfiguredUnknown explains an absent setting with no verified default.
	NotConfiguredUnknown = "the setting is not configured and LASA has no verified vendor default for it"
)
