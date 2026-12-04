Name: gone-fixture
Version: 1.2
Release: 3
Summary: A package that is installed and removed again
License: MIT
BuildArch: noarch

%description
Files for the tests of vaultd's reading of the rpm database, which
nobody owns once the package is gone.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/usr/lib/gone
echo a > %{buildroot}/usr/bin/gone-tool
echo b > %{buildroot}/usr/lib/gone/fixture-tool

%files
/usr/bin/gone-tool
/usr/lib/gone/fixture-tool
