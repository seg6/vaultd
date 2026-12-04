Name: vaultd-fixture
Version: 1.2
Release: 3
Summary: A package that exists to be looked up
License: MIT
BuildArch: noarch

%description
Files for the tests of vaultd's reading of the rpm database.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/usr/sbin %{buildroot}/usr/lib/fixture %{buildroot}/etc
echo a > %{buildroot}/usr/bin/fixture-tool
echo b > %{buildroot}/usr/sbin/fixture-daemon
echo c > %{buildroot}/usr/lib/fixture/fixture-tool
echo d > %{buildroot}/etc/fixture.conf

%files
/usr/bin/fixture-tool
/usr/sbin/fixture-daemon
/usr/lib/fixture/fixture-tool
%config /etc/fixture.conf
