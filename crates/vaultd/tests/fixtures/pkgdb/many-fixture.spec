Name: many-fixture
Version: 1.2
Release: 3
Summary: A package with many files
License: MIT
BuildArch: noarch

%description
Files for the tests of vaultd's reading of the rpm database: enough of
them that rpm has to rebuild its index of names to make room, and many
of one name, which follow one another in the index.

%install
for n in $(seq 520); do
    mkdir -p %{buildroot}/usr/share/many-fixture/$n
    echo $n > %{buildroot}/usr/share/many-fixture/$n/same-name
    echo $n > %{buildroot}/usr/share/many-fixture/file-$n
done
mkdir -p %{buildroot}/usr/bin
echo m > %{buildroot}/usr/bin/many-tool

%files
/usr/bin/many-tool
/usr/share/many-fixture
