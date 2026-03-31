## Enable JSON log output and ensure the HTTP analyzer is loaded.
## Used by the Zeek network observation demo.

@load base/protocols/http
@load base/protocols/dns

redef LogAscii::use_json = T;
