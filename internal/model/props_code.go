package model

// Properties of machines read from their files, of code and of images.
const (
	// PropHostScanned marks a machine whose files and packages were read. It
	// stays on a node that is joined with the cloud's node of the machine.
	PropHostScanned     = "host_scanned"      // bool
	PropSSHRootLogin    = "ssh_root_login"    // bool, sshd lets root sign in directly
	PropSSHPasswordAuth = "ssh_password_auth" // bool, sshd accepts a password alone
	PropShadowOpen      = "shadow_open"       // bool, others than root can change or read the password hashes
	PropSudoersOpen     = "sudoers_open"      // bool, others than root can change who may become root
	PropHostFirewall    = "host_firewall"     // bool, a firewall of the machine starts with it
	PropEndOfLife       = "end_of_life"       // bool, the operating system no longer gets fixes

	PropCriticalCVEs     = "critical_cves"     // number, in the dependencies of a repository
	PropHighCVEs         = "high_cves"         // number
	PropSuppressedChecks = "suppressed_checks" // bool, comments in the code turn scanner checks off
	PropUnpinnedModules  = "unpinned_modules"  // bool, a remote module with no fixed version
)

var _ = register(map[string]Kind{
	PropHostScanned: KindBool, PropSSHRootLogin: KindBool, PropSSHPasswordAuth: KindBool,
	PropShadowOpen: KindBool, PropSudoersOpen: KindBool, PropHostFirewall: KindBool, PropEndOfLife: KindBool,
	PropCriticalCVEs: KindNumber, PropHighCVEs: KindNumber,
	PropSuppressedChecks: KindBool, PropUnpinnedModules: KindBool,
})
