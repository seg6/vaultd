Name: long-fixture
Version: 1.2
Release: 3
Summary: A package whose files have long names
License: MIT
BuildArch: noarch

%description
Files for the tests of vaultd's reading of the rpm database: one whose
name is as long as a name can be, and one many directories down.

%install
longest=$(printf 'n%%.0s' $(seq 255))
deep=%{buildroot}/usr/share/long-fixture/a/directory/that/is/a/long/way/down/from/the/top/of/the/tree
mkdir -p %{buildroot}/usr/lib/long-fixture $deep
echo a > %{buildroot}/usr/lib/long-fixture/$longest
echo b > $deep/long-tool

%files
/usr/lib/long-fixture
/usr/share/long-fixture
