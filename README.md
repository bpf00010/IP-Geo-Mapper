IP Geo-Mapper

IP Geo-Mapper is a C#-based web application that utilizes the Npcap driver and SharpPcap library to capture and analyze real-time network traffic through a mirrored switch port. It bridges the gap between affordable networking hardware and high-end monitoring tools by providing a detailed dashboard of incoming and outgoing packets.

Key Features:

Real-Time Packet Sniffing: Select network interfaces and toggle data analysis using promiscuous mode.


Geographic & ASN Mapping: Identifies source and destination IP addresses, mapping them to specific countries and companies using the GeoLite2 database.


Failover Data Enrichment: Integrates the ipwho.is API to provide in-depth analysis when local database lookups are insufficient.


WebUI: Pretty standard razor pages template for now, I expect to overhaul this in the future but I'm not a UI Designer.

Technical Stack

Language: C# 


Framework: .NET (Razor Pages) 


Libraries: SharpPcap, Npcap driver 


Databases/APIs: GeoLite2 City + ASN, ipwho.is API

Reccomended Requirements:

Personally to get the most out of it you will need a unmanaged switch with at least port mirroring capabilities, best practice would be placing the switch before your router, to actually intercept traffic before reaching your network if possible. 

The current setup doesn't have a package built for it yet. You can set it up with Visual Studio for now its built it Dotnet 10. You will need to obtain the maxmind datbase online:
https://www.maxmind.com/en/geoip-databases

Ensure you download and install the npcap driver, sharpcap library from nuget package manager, as well as the 2 GeoLite packages as well. Compiler errors will likely detail whats missing and what you need to install if you don't like to read.

