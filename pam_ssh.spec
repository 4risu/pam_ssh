Summary: pam_ssh package
Name: pam_ssh
Version: 1.9
Release: 1
URL: http://sourceforge.net/projects/pam-ssh/
Source0: %{name}-%{version}.tar.gz
License: BSD
BuildRoot: %{_tmppath}/%{name}-root
Requires: pam, openssh, openssh-clients
BuildRequires: pam-devel
Group: System Environment/Base

%description
This PAM module provides single sign-on behavior for UNIX using SSH. Users
are authenticated by decrypting their SSH private keys with the password
provided (probably to XDM). In the PAM session phase, an ssh-agent process is
started and keys are added.

%prep
%setup -q

%define _libdir /%{_lib}/security

%build
%configure --program-prefix=%{?_program_prefix:%{_program_prefix}}
make clean
make

%install
rm -rf $RPM_BUILD_ROOT
%makeinstall 

%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,root,root)
/lib/security/pam_ssh.so.*
/lib/security/pam_ssh.so
%{_mandir}/*/pam_ssh*

%changelog
* Fri Aug 16 2002 Dumas Patrice <dumas@centre-cired.fr>
- Initial build.
