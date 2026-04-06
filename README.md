IP Geo-Mapper

IP Geo-Mapper is a C#-based web application that utilizes the Npcap driver and SharpPcap library to capture and analyze real-time network traffic through a mirrored switch port. It bridges the gap between affordable networking hardware and high-end monitoring tools by providing a detailed dashboard of incoming and outgoing packets.

Key Features:

Real-Time Packet Sniffing: Select network interfaces and toggle data analysis using promiscuous mode.


Geographic & ASN Mapping: Identifies source and destination IP addresses, mapping them to specific countries and companies using the GeoLite2 database.


Failover Data Enrichment: Integrates the ipwho.is API to provide in-depth analysis when local database lookups are insufficient.


Web-Based UI: A streamlined frontend built with Razor Pages for monitoring traffic and performing deep-dive analysis on suspicious packets.

Technical Stack

Language: C# 


Framework: .NET (Razor Pages) 


Libraries: SharpPcap, Npcap driver 


Databases/APIs: GeoLite2 City + ASN, ipwho.is API
