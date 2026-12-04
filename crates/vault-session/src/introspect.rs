//! What each kind of object says about itself when asked to introspect.

const HEAD: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node>
"#;

const COMMON: &str = r#" <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect"><arg name="xml" type="s" direction="out"/></method>
 </interface>
 <interface name="org.freedesktop.DBus.Peer">
  <method name="Ping"/>
  <method name="GetMachineId"><arg name="machine_uuid" type="s" direction="out"/></method>
 </interface>
"#;

const PROPERTIES: &str = r#" <interface name="org.freedesktop.DBus.Properties">
  <method name="Get">
   <arg name="interface_name" type="s" direction="in"/>
   <arg name="property_name" type="s" direction="in"/>
   <arg name="value" type="v" direction="out"/>
  </method>
  <method name="GetAll">
   <arg name="interface_name" type="s" direction="in"/>
   <arg name="properties" type="a{sv}" direction="out"/>
  </method>
  <method name="Set">
   <arg name="interface_name" type="s" direction="in"/>
   <arg name="property_name" type="s" direction="in"/>
   <arg name="value" type="v" direction="in"/>
  </method>
  <signal name="PropertiesChanged">
   <arg name="interface_name" type="s"/>
   <arg name="changed_properties" type="a{sv}"/>
   <arg name="invalidated_properties" type="as"/>
  </signal>
 </interface>
"#;

pub const SERVICE: &str = r#" <interface name="org.freedesktop.Secret.Service">
  <method name="OpenSession">
   <arg name="algorithm" type="s" direction="in"/>
   <arg name="input" type="v" direction="in"/>
   <arg name="output" type="v" direction="out"/>
   <arg name="result" type="o" direction="out"/>
  </method>
  <method name="CreateCollection">
   <arg name="properties" type="a{sv}" direction="in"/>
   <arg name="alias" type="s" direction="in"/>
   <arg name="collection" type="o" direction="out"/>
   <arg name="prompt" type="o" direction="out"/>
  </method>
  <method name="SearchItems">
   <arg name="attributes" type="a{ss}" direction="in"/>
   <arg name="unlocked" type="ao" direction="out"/>
   <arg name="locked" type="ao" direction="out"/>
  </method>
  <method name="Unlock">
   <arg name="objects" type="ao" direction="in"/>
   <arg name="unlocked" type="ao" direction="out"/>
   <arg name="prompt" type="o" direction="out"/>
  </method>
  <method name="Lock">
   <arg name="objects" type="ao" direction="in"/>
   <arg name="locked" type="ao" direction="out"/>
   <arg name="Prompt" type="o" direction="out"/>
  </method>
  <method name="GetSecrets">
   <arg name="items" type="ao" direction="in"/>
   <arg name="session" type="o" direction="in"/>
   <arg name="secrets" type="a{o(oayays)}" direction="out"/>
  </method>
  <method name="ReadAlias">
   <arg name="name" type="s" direction="in"/>
   <arg name="collection" type="o" direction="out"/>
  </method>
  <method name="SetAlias">
   <arg name="name" type="s" direction="in"/>
   <arg name="collection" type="o" direction="in"/>
  </method>
  <signal name="CollectionCreated"><arg name="collection" type="o"/></signal>
  <signal name="CollectionDeleted"><arg name="collection" type="o"/></signal>
  <signal name="CollectionChanged"><arg name="collection" type="o"/></signal>
  <property name="Collections" type="ao" access="read"/>
 </interface>
"#;

pub const COLLECTION: &str = r#" <interface name="org.freedesktop.Secret.Collection">
  <method name="Delete"><arg name="prompt" type="o" direction="out"/></method>
  <method name="SearchItems">
   <arg name="attributes" type="a{ss}" direction="in"/>
   <arg name="results" type="ao" direction="out"/>
  </method>
  <method name="CreateItem">
   <arg name="properties" type="a{sv}" direction="in"/>
   <arg name="secret" type="(oayays)" direction="in"/>
   <arg name="replace" type="b" direction="in"/>
   <arg name="item" type="o" direction="out"/>
   <arg name="prompt" type="o" direction="out"/>
  </method>
  <signal name="ItemCreated"><arg name="item" type="o"/></signal>
  <signal name="ItemDeleted"><arg name="item" type="o"/></signal>
  <signal name="ItemChanged"><arg name="item" type="o"/></signal>
  <property name="Items" type="ao" access="read"/>
  <property name="Label" type="s" access="readwrite"/>
  <property name="Locked" type="b" access="read"/>
  <property name="Created" type="t" access="read"/>
  <property name="Modified" type="t" access="read"/>
 </interface>
"#;

pub const ITEM: &str = r#" <interface name="org.freedesktop.Secret.Item">
  <method name="Delete"><arg name="Prompt" type="o" direction="out"/></method>
  <method name="GetSecret">
   <arg name="session" type="o" direction="in"/>
   <arg name="secret" type="(oayays)" direction="out"/>
  </method>
  <method name="SetSecret"><arg name="secret" type="(oayays)" direction="in"/></method>
  <property name="Locked" type="b" access="read"/>
  <property name="Attributes" type="a{ss}" access="readwrite"/>
  <property name="Label" type="s" access="readwrite"/>
  <property name="Type" type="s" access="readwrite"/>
  <property name="Created" type="t" access="read"/>
  <property name="Modified" type="t" access="read"/>
 </interface>
"#;

pub const SESSION: &str = r#" <interface name="org.freedesktop.Secret.Session">
  <method name="Close"/>
 </interface>
"#;

pub const PROMPT: &str = r#" <interface name="org.freedesktop.Secret.Prompt">
  <method name="Prompt"><arg name="window-id" type="s" direction="in"/></method>
  <method name="Dismiss"/>
  <signal name="Completed">
   <arg name="dismissed" type="b"/>
   <arg name="result" type="v"/>
  </signal>
 </interface>
"#;

pub const PORTAL_SECRET: &str = r#" <interface name="org.freedesktop.impl.portal.Secret">
  <method name="RetrieveSecret">
   <arg name="handle" type="o" direction="in"/>
   <arg name="app_id" type="s" direction="in"/>
   <arg name="fd" type="h" direction="in"/>
   <arg name="options" type="a{sv}" direction="in"/>
   <arg name="response" type="u" direction="out"/>
   <arg name="results" type="a{sv}" direction="out"/>
  </method>
  <property name="version" type="u" access="read"/>
 </interface>
"#;

pub const PORTAL_REQUEST: &str = r#" <interface name="org.freedesktop.impl.portal.Request">
  <method name="Close"/>
 </interface>
"#;

/// KWallet's interface as KDE defines it, with the three calls its last
/// major version still had. The order is KDE's: of two methods with one
/// name, some clients go by the one they read last.
pub const KWALLET: &str = r#" <interface name="org.kde.KWallet">
  <signal name="walletListDirty"/>
  <signal name="walletCreated">
   <arg name="wallet" type="s"/>
  </signal>
  <signal name="walletOpened">
   <arg name="wallet" type="s"/>
  </signal>
  <signal name="walletAsyncOpened">
   <arg name="tId" type="i"/>
   <arg name="handle" type="i"/>
  </signal>
  <signal name="walletDeleted">
   <arg name="wallet" type="s"/>
  </signal>
  <signal name="walletClosed">
   <arg name="wallet" type="s"/>
  </signal>
  <signal name="walletClosed">
   <arg name="handle" type="i"/>
   <annotation name="org.freedesktop.DBus.Deprecated" value="true"/>
  </signal>
  <signal name="walletClosedId">
   <arg name="handle" type="i"/>
  </signal>
  <signal name="allWalletsClosed"/>
  <signal name="folderListUpdated">
   <arg name="wallet" type="s"/>
  </signal>
  <signal name="folderUpdated">
   <arg type="s"/>
   <arg type="s"/>
  </signal>
  <signal name="applicationDisconnected">
   <arg name="wallet" type="s"/>
   <arg name="application" type="s"/>
  </signal>
  <method name="isEnabled">
   <arg type="b" direction="out"/>
  </method>
  <method name="open">
   <arg type="i" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
   <arg name="wId" type="x" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="openPath">
   <arg type="i" direction="out"/>
   <arg name="path" type="s" direction="in"/>
   <arg name="wId" type="x" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="openAsync">
   <arg type="i" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
   <arg name="wId" type="x" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
   <arg name="handleSession" type="b" direction="in"/>
  </method>
  <method name="openPathAsync">
   <arg type="i" direction="out"/>
   <arg name="path" type="s" direction="in"/>
   <arg name="wId" type="x" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
   <arg name="handleSession" type="b" direction="in"/>
  </method>
  <method name="close">
   <arg type="i" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
   <arg name="force" type="b" direction="in"/>
  </method>
  <method name="close">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="force" type="b" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="sync">
   <arg name="handle" type="i" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
   <annotation name="org.freedesktop.DBus.Method.NoReply" value="true"/>
  </method>
  <method name="deleteWallet">
   <arg type="i" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
  </method>
  <method name="isOpen">
   <arg type="b" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
  </method>
  <method name="isOpen">
   <arg type="b" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
  </method>
  <method name="users">
   <arg type="as" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
  </method>
  <method name="changePassword">
   <arg name="wallet" type="s" direction="in"/>
   <arg name="wId" type="x" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="wallets">
   <arg type="as" direction="out"/>
  </method>
  <method name="folderList">
   <arg type="as" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="hasFolder">
   <arg type="b" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="createFolder">
   <arg type="b" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="removeFolder">
   <arg type="b" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="entryList">
   <arg type="as" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="readEntry">
   <arg type="ay" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="readMap">
   <arg type="ay" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="readPassword">
   <arg type="s" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="readEntryList">
   <arg type="a{sv}" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
   <annotation name="org.freedesktop.DBus.Deprecated" value="true"/>
  </method>
  <method name="entriesList">
   <arg type="a{sv}" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="readMapList">
   <arg type="a{sv}" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
   <annotation name="org.freedesktop.DBus.Deprecated" value="true"/>
  </method>
  <method name="mapList">
   <arg type="a{sv}" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="readPasswordList">
   <arg type="a{sv}" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
   <annotation name="org.freedesktop.DBus.Deprecated" value="true"/>
  </method>
  <method name="passwordList">
   <arg type="a{sv}" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="renameEntry">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="oldName" type="s" direction="in"/>
   <arg name="newName" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="writeEntry">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="value" type="ay" direction="in"/>
   <arg name="entryType" type="i" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="writeEntry">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="value" type="ay" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="writeMap">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="value" type="ay" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="writePassword">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="value" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="hasEntry">
   <arg type="b" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="entryType">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="removeEntry">
   <arg type="i" direction="out"/>
   <arg name="handle" type="i" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
   <arg name="appid" type="s" direction="in"/>
  </method>
  <method name="disconnectApplication">
   <arg type="b" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
   <arg name="application" type="s" direction="in"/>
  </method>
  <method name="reconfigure"/>
  <method name="folderDoesNotExist">
   <arg type="b" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
  </method>
  <method name="keyDoesNotExist">
   <arg type="b" direction="out"/>
   <arg name="wallet" type="s" direction="in"/>
   <arg name="folder" type="s" direction="in"/>
   <arg name="key" type="s" direction="in"/>
  </method>
  <method name="closeAllWallets"/>
  <method name="networkWallet">
   <arg type="s" direction="out"/>
  </method>
  <method name="localWallet">
   <arg type="s" direction="out"/>
  </method>
  <method name="pamOpen">
   <arg name="wallet" type="s" direction="in"/>
   <arg name="passwordHash" type="ay" direction="in"/>
   <arg name="sessionTimeout" type="i" direction="in"/>
   <annotation name="org.freedesktop.DBus.Method.NoReply" value="true"/>
  </method>
 </interface>
"#;

/// The document for one object: its own interface, if it has one, whether
/// it has properties, and the names of the nodes below it.
pub fn document(interface: Option<&str>, properties: bool, children: &[String]) -> String {
    let mut xml = String::from(HEAD);
    xml.push_str(COMMON);
    if properties {
        xml.push_str(PROPERTIES);
    }
    if let Some(interface) = interface {
        xml.push_str(interface);
    }
    for child in children {
        // Children are path elements: letters, digits and underscores.
        xml.push_str(&format!(" <node name=\"{child}\"/>\n"));
    }
    xml.push_str("</node>\n");
    xml
}
