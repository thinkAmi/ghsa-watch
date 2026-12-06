package inventory

import (
	"context"
	"slices"
	"testing"
)

func TestRegistryConfigFiles(t *testing.T) {
	got := RegistryConfigFiles("apps/web/pnpm-lock.yaml")
	want := []string{"apps/web/.npmrc", "apps/web/.yarnrc.yml", "apps/.npmrc", "apps/.yarnrc.yml", ".npmrc", ".yarnrc.yml"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	if got := RegistryConfigFiles("yarn.lock"); !slices.Equal(got, []string{".npmrc", ".yarnrc.yml"}) {
		t.Errorf("root: %v", got)
	}
	for _, p := range []string{"Gemfile.lock", "package-lock.json"} {
		if got := RegistryConfigFiles(p); got != nil {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestRegistryConfig_NPMRC(t *testing.T) {
	rc := NewRegistryConfig()
	rc.AddNPMRC([]byte(`
# comment
@my-org:registry=https://npm.pkg.github.com
@public-scope:registry=https://registry.npmjs.org/
@env-scope:registry=${PRIVATE_REGISTRY}
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
`))
	cases := map[string]bool{
		"lodash":            true,
		"@babel/core":       true,
		"@my-org/secret":    false,
		"@My-Org/secret":    false,
		"@public-scope/foo": true,
		"@env-scope/foo":    false,
	}
	for name, want := range cases {
		if got := rc.IsPublic(name); got != want {
			t.Errorf("IsPublic(%q) = %v, want %v", name, got, want)
		}
	}

	rc = NewRegistryConfig()
	rc.AddNPMRC([]byte("registry = \"https://npm.internal.example.com/\"\n"))
	if rc.IsPublic("lodash") {
		t.Error("既定のレジストリが npmjs 以外なら、すべて非公開")
	}
	rc = NewRegistryConfig()
	rc.AddNPMRC([]byte("registry=https://registry.yarnpkg.com\n"))
	if !rc.IsPublic("lodash") {
		t.Error("registry.yarnpkg.com は公開")
	}
}

func TestRegistryConfig_YarnRC(t *testing.T) {
	rc := NewRegistryConfig()
	rc.AddYarnRC([]byte(`nodeLinker: node-modules
npmScopes:
  my-org:
    npmAlwaysAuth: true
    npmAuthToken: "${NPM_TOKEN}"
  other:
    npmRegistryServer: "https://registry.npmjs.org"
  gh:
    npmRegistryServer: "https://npm.pkg.github.com"
`))
	cases := map[string]bool{
		"lodash":         true,
		"@my-org/secret": false, // npmjs でも認証付きなら private の可能性がある
		"@other/foo":     true,
		"@gh/foo":        false,
	}
	for name, want := range cases {
		if got := rc.IsPublic(name); got != want {
			t.Errorf("IsPublic(%q) = %v, want %v", name, got, want)
		}
	}

	rc = NewRegistryConfig()
	rc.AddYarnRC([]byte(`npmRegistryServer: "https://verdaccio.internal"`))
	if rc.IsPublic("lodash") {
		t.Error("npmRegistryServer が npmjs 以外なら、すべて非公開")
	}
	rc = NewRegistryConfig()
	rc.AddYarnRC([]byte("npmScopes: [broken"))
	if rc.IsPublic("lodash") {
		t.Error("読めない設定ファイルでは、すべて非公開")
	}
}

const pnpmLockScoped = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      '@my-org/secret':
        specifier: ^1.0.0
        version: 1.0.0
      lodash:
        specifier: ^4.17.20
        version: 4.17.20

packages:

  '@my-org/secret@1.0.0':
    resolution: {integrity: sha512-z}

  lodash@4.17.20:
    resolution: {integrity: sha512-x}

snapshots:

  '@my-org/secret@1.0.0': {}

  lodash@4.17.20: {}
`

const yarnBerryScoped = `__metadata:
  version: 8
  cacheKey: 10c0

"@my-org/secret@npm:^1.0.0":
  version: 1.0.0
  resolution: "@my-org/secret@npm:1.0.0"
  checksum: 10c0/def
  languageName: node
  linkType: hard

"lodash@npm:^4.17.20":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 10c0/abc
  languageName: node
  linkType: hard
`

func TestParse_PrivateScopes(t *testing.T) {
	rc := NewRegistryConfig()
	rc.AddFile(".npmrc", []byte("@my-org:registry=https://npm.pkg.github.com\n"))
	deps, err := Parse(context.Background(), "pnpm-lock.yaml", []byte(pnpmLockScoped), rc)
	if err != nil {
		t.Fatal(err)
	}
	check(t, deps, EcosystemNPM, map[string]want{
		"@my-org/secret": {version: "1.0.0", public: false, directNA: true},
		"lodash":         {version: "4.17.20", public: true, directNA: true},
	})

	rc = NewRegistryConfig()
	rc.AddFile("web/.yarnrc.yml", []byte("npmScopes:\n  my-org:\n    npmRegistryServer: https://npm.pkg.github.com\n"))
	deps, err = Parse(context.Background(), "web/yarn.lock", []byte(yarnBerryScoped), rc)
	if err != nil {
		t.Fatal(err)
	}
	check(t, deps, EcosystemNPM, map[string]want{
		"@my-org/secret": {version: "1.0.0", public: false, directNA: true},
		"lodash":         {version: "4.17.21", public: true, directNA: true},
	})
}
