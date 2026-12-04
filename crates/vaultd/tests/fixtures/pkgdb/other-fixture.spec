Name: other-fixture
Version: 1.2
Release: 3
Summary: A package that exists to be looked up
License: MIT
BuildArch: noarch

%description
Files for the tests of vaultd's reading of the rpm database.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/usr/sbin %{buildroot}/usr/lib/other %{buildroot}/etc
echo a > %{buildroot}/usr/bin/other-tool
echo b > %{buildroot}/usr/sbin/other-daemon
echo c > %{buildroot}/usr/lib/other/fixture-tool
echo d > %{buildroot}/etc/other.conf

%files
/usr/bin/other-tool
/usr/sbin/other-daemon
/usr/lib/other/fixture-tool
%config /etc/other.conf
