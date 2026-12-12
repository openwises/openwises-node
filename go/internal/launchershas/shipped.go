// Package launchershas lists every Codex scoped launcher OpenWises has
// shipped to a workspace (~/.codex/openwises/launcher.py). A seat launcher
// with one of these digests is ours: the managed flow may replace it, and a
// managed marker sealed for one of them still identifies our own files even
// after an out-of-band swap to another shipped launcher (pilot node 2026-11-14).
// Add each new launcher build here when it ships.
package launchershas

var shipped = map[string]bool{
	"0ccc6e19127542309f7d582f52cc0fe989645572eb65a96395730d83c47a6706": true, // legacy Python launcher
	"05378628517c36aed8341b2f12aebe77f38b419f4aae527a275a4b60e338f1da": true,
	"15254773afc93a7af51571862deb7de54881522ed6966261a714cbfd67c93103": true,
	"4f573b7bc10511e9aeab4b040a7ba65815218d1be88ed71bebe28413d609f4e8": true,
	"5944e00c1196163dc5d2f72b5a14a74d027368f5c0a96e158710074441874615": true,
	"63d6940f488fc4fc1b677cc18440f57c0af729e18974b773525a9e451ee6c4c2": true,
	"96b59610fddaed4d894dea1aa836706f00fbba502799f1f8446ea6481d74a68b": true,
	"df24cdc3284a709f5c63491ed02ee08278355a75d2bf723f6f55f564278a5a47": true,
	"c0d66879137b4f122392f973d401d00e9c6bacace9db8ca1ae83b3c3ddbfe6a6": true, // 066bf3f --no-daemon
	"08476e1eeb1fd235ba1f97b613ccf3c74ea2032a384f0135d8ae13d0f11abf0e": true, // 62a7bf3 (pilot node v5)
	"e7d86919936a764ee40c0d34a3d4af4ce8e76446cdd70bb9f8ed6c29cfbdcec0": true,
	// Release bundle launchers (bin/openwises-codex-scoped-launcher), amd64 then arm64.
	"74f2a64a13cf197fddc2dc046f7a29fb6ae74849036eedcb2668619522aca8c6": true, // 1.0.4
	"3e8dd1522ae1d2c8e5a7778cde21ec6768ffef8a231f3c6bdaf01ed80c6ecd3d": true,
	"dc27042d841b8683f35afc47ed59982be501f86f34b8652c9105c313e2c4024d": true, // 1.0.5, 1.0.6
	"b691694cdf28256f384ffde49001b904a12b27af69f1b7a4f7db518918be60bb": true,
	"6005cb040ef6b6e07c0f92f2fbdfb2d91b0cfeb6a6ef45a8801dff570f7477e3": true, // 1.0.7
	"3d853fe61ab84b57da420ece2edd3b93a9c11128c2bbeda9b03c0476d39c7444": true,
	"07546967d82a110518b024007aebbd4bdf41e1678afa21c26922f7e8f95a3b4f": true, // 1.0.8
	"dc7f89b2e29d02b5c83ed81659de399c8a6823892c0b0d856ac9809db1fcb65e": true,
	"99f763e190ac739818e531d750600c2a53647e1d5134bb06e1e24e525c73f50b": true, // 1.0.9 amd64
	"f2995e4ddd2040b41fc5573966cd12b23ee8a4ac616c589c9479a8be52b3f65b": true, // 1.0.9 arm64
	"e81ee78f8dc753cc193b8224b6c86c2b36d8a454aacd4074ed19e51e55e3e489": true, // 1.0.32, 1.0.33 amd64
	"929b08a842544e67988cdb142c0578c777a220e6141fc3df1e8574575fe8effe": true, // 1.0.32, 1.0.33 arm64
}

// Shipped reports whether the lowercase hex sha256 is a launcher we shipped.
func Shipped(sha string) bool { return shipped[sha] }
