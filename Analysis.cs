using System;
using System.Collections.Generic;
using System.Collections.Frozen;
using System.Net;
using System.Net.Sockets;
using System.IO;
using PacketDotNet;
using MaxMind.GeoIP2;
using SharpPcap;
using System.Linq;

namespace IP_Geo_MapperCore
{
    public class Analysis
    {
        private readonly CaptureInterface _captureInterface;
        private readonly TrafficAggregator _aggregator;

        private readonly DatabaseReader _cityReader;
        private readonly DatabaseReader _asnReader;

        //list of procs from wikipeadia so we can hav ethme in a local database
        private static readonly FrozenDictionary<int, string> _knownPorts = new Dictionary<int, string>
        {
            { 1, "TCPMUX" }, { 5, "RJE" }, { 7, "Echo" }, { 9, "Discard" }, { 11, "Systat" },
            { 13, "Daytime" }, { 17, "QOTD" }, { 18, "MSP" }, { 19, "CHARGEN" }, { 20, "FTP-Data" },
            { 21, "FTP" }, { 22, "SSH" }, { 23, "Telnet" }, { 24, "LMTP" }, { 25, "SMTP" },
            { 37, "Time" }, { 42, "Host Name" }, { 43, "WHOIS" }, { 49, "TACACS" }, { 53, "DNS" },
            { 67, "DHCP/BOOTP" }, { 68, "DHCP/BOOTP" }, { 69, "TFTP" }, { 70, "Gopher" }, { 79, "Finger" }, 
            { 80, "HTTP" }, { 88, "Kerberos" }, { 95, "SUPDUP" }, { 101, "NIC Host" }, { 102, "TSAP" },
            { 104, "DICOM" }, { 109, "POP2" }, { 110, "POP3" }, { 111, "ONC RPC" }, { 113, "Ident" },
            { 115, "SFTP" }, { 119, "NNTP" }, { 123, "NTP" }, { 135, "DCE/RPC" }, { 137, "NetBIOS-NS" },
            { 138, "NetBIOS-DGM" }, { 139, "NetBIOS-SSN" }, { 143, "IMAP" }, { 161, "SNMP" }, { 162, "SNMPTRAP" },
            { 177, "XDMCP" }, { 179, "BGP" }, { 194, "IRC" }, { 209, "QMTP" }, { 220, "IMAP3" },
            { 389, "LDAP" }, { 427, "SLP" }, { 443, "HTTPS" }, { 445, "SMB" }, { 464, "Kpasswd" },
            { 465, "SMTPS" }, { 500, "ISAKMP/IKE" }, { 512, "Rexec" }, { 513, "Rlogin" }, { 514, "Syslog" },
            { 515, "LPD" }, { 520, "RIP" }, { 521, "RIPng" }, { 524, "NCP" }, { 530, "RPC" }, 
            { 540, "UUCP" }, { 546, "DHCPv6-Client" }, { 547, "DHCPv6-Server" }, { 548, "AFP" }, { 554, "RTSP" }, 
            { 563, "NNTPS" }, { 587, "SMTP-Submission" }, { 631, "IPP" }, { 636, "LDAPS" }, { 646, "LDP" },
            { 749, "Kerberos-Admin" }, { 853, "DNS-over-TLS" }, { 860, "iSCSI" }, { 873, "Rsync" }, { 989, "FTPS-Data" },
            { 990, "FTPS-Control" }, { 992, "Telnet-SSL" }, { 993, "IMAPS" }, { 995, "POP3S" },
  
            { 3306, "MySQL" }, { 3389, "RDP" }, { 5432, "PostgreSQL" }, { 6379, "Redis" }, { 8080, "HTTP-Alt" }
        }.ToFrozenDictionary();

        private static readonly FrozenDictionary<int, string> _knownIpProtocols = new Dictionary<int, string>
        {
            { 0, "HOPOPT" }, { 1, "ICMP" }, { 2, "IGMP" }, { 3, "GGP" }, { 4, "IPv4" },
            { 5, "ST" }, { 6, "TCP" }, { 7, "CBT" }, { 8, "EGP" }, { 9, "IGP" },
            { 17, "UDP" }, { 27, "RDP" }, { 33, "DCCP" }, { 41, "IPv6" }, { 43, "IPv6-Route" },
            { 44, "IPv6-Frag" }, { 46, "RSVP" }, { 47, "GRE" }, { 50, "ESP" }, { 51, "AH" },
            { 58, "IPv6-ICMP" }, { 59, "IPv6-NoNxt" }, { 60, "IPv6-Opts" }, { 88, "EIGRP" }, { 89, "OSPF" },
            { 97, "EtherIP" }, { 103, "PIM" }, { 112, "VRRP" }, { 115, "L2TP" }, { 132, "SCTP" },
            { 136, "UDPLite" }, { 137, "MPLS-in-IP" }, { 143, "Ethernet" }
        }.ToFrozenDictionary();

        private static readonly FrozenSet<int> _knownServicePorts = new HashSet<int>
        {
            
            22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 1433, 3306, 5432, 6379, 6443, 8080
        }.ToFrozenSet();

        public Analysis(CaptureInterface captureInterface, TrafficAggregator aggregator)
        {
            _captureInterface = captureInterface;
            _aggregator = aggregator;

            string dataPath = ResolveDataDirectory();
            
            _cityReader = new DatabaseReader(Path.Combine(dataPath, "GeoLite2-City.mmdb"));
            _asnReader = new DatabaseReader(Path.Combine(dataPath, "GeoLite2-ASN.mmdb"));

            _captureInterface.Capture += AnalyzePacket;
        }

        private void AnalyzePacket(PacketCapture packetCapture)
        {
            var capturedPacket = packetCapture.GetPacket();
            var parsedNetworkPacket = Packet.ParsePacket(capturedPacket.LinkLayerType, capturedPacket.Data);

            var ethernetPacket = parsedNetworkPacket.Extract<EthernetPacket>();
            var ipPacket = parsedNetworkPacket.Extract<IPPacket>();

            //creating a way to stop anayze if its not even a packet thats useful
            if (ethernetPacket == null || ipPacket == null)
            {
                return; 
            }

            var analyzedPacketProfile = new ModelMapping
            {
                SourceMac = ethernetPacket.SourceHardwareAddress.ToString(),
                DestinationMac = ethernetPacket.DestinationHardwareAddress.ToString(),
                SourceIP = ipPacket.SourceAddress.ToString(),
                DestIP = ipPacket.DestinationAddress.ToString(),
                Protocol = (int)ipPacket.Protocol,
                TimeStampFromPAcket = capturedPacket.Timeval.Date,
                Legnth = ipPacket.TotalLength 
            };

            //variables to detceet if its tcp/udp
            var tcpPacket = parsedNetworkPacket.Extract<TcpPacket>();
            var udpPacket = parsedNetworkPacket.Extract<UdpPacket>();

            if (tcpPacket != null)
            {
                DetermineApplicationFromTransport(tcpPacket.SourcePort, tcpPacket.DestinationPort, analyzedPacketProfile);
            }
            else if (udpPacket != null)
            {
                DetermineApplicationFromTransport(udpPacket.SourcePort, udpPacket.DestinationPort, analyzedPacketProfile);
            }
            else
            {
                analyzedPacketProfile.ApplicationDataType = _knownIpProtocols.GetValueOrDefault((int)ipPacket.Protocol, $"IP-{(int)ipPacket.Protocol}");
            }

            var geoLookupTargetIp = DetermineGeoLookupTargetAndDirection(analyzedPacketProfile);
            
            //Just enrich with maxmind on the packet profiel
            EnrichWithGeoData(analyzedPacketProfile, geoLookupTargetIp);
            
            //Provide server tags
            ApplyKnownServerTags(analyzedPacketProfile, geoLookupTargetIp);

            _aggregator.AddPacket(analyzedPacketProfile); 
        }

        private void DetermineApplicationFromTransport(int sourcePortNumber, int destinationPortNumber, ModelMapping packetProfile)
        {
            packetProfile.SourcePort = sourcePortNumber;
            packetProfile.DestinationPort = destinationPortNumber;

            if (_knownPorts.TryGetValue(destinationPortNumber, out var destinationMappedApplication))
            {
                packetProfile.ApplicationDataType = destinationMappedApplication;
            }
            else if (_knownPorts.TryGetValue(sourcePortNumber, out var sourceMappedApplication))
            {
                packetProfile.ApplicationDataType = sourceMappedApplication;
            }
            else
            {
                //giving specific fall back details nested in if statements...

                //so many if statements...........
                //why is networking like this
                int classificationPort = destinationPortNumber;
                if (destinationPortNumber >= 49152 && sourcePortNumber < 49152)
                {
                    classificationPort = sourcePortNumber;
                }

                if (classificationPort is >= 1024 and <= 49151)
                {
                    packetProfile.ApplicationDataType = $"Registered ({classificationPort})";
                }
                else if (classificationPort is >= 49152 and <= 65535)
                {
                    packetProfile.ApplicationDataType = $"Device Specific ({classificationPort})";
                }
                else
                {
                    packetProfile.ApplicationDataType = $"Well-Known (Unmapped {classificationPort})";
                }
            }
        }

        private void EnrichWithGeoData(ModelMapping profile, string targetIpForLookup)
        {
            if (IsPrivateIp(targetIpForLookup))
            {
                profile.DestinationCountry = "Local Area Network (LAN)";
                profile.DestinationIsoCode = "LAN";
                profile.DestinationState = "Local Network";
                profile.DestinationCity = "Local Network";
                profile.DestinationOrganization = "Local Area Network (LAN)";
                return;
            }

            // Set assumed defaults for public IPs
            profile.DestinationCountry = "Public Internet (Location Unavailable)";
            profile.DestinationIsoCode = "UN";
            profile.DestinationState = "Unknown Region";
            profile.DestinationCity = "Unknown City";
            profile.DestinationOrganization = "Public Internet (Organization Unavailable)";

            try
            {
                if (_cityReader.TryCity(targetIpForLookup, out var cityResponse))
                {
                    profile.DestinationCountry = cityResponse.Country.Name ?? profile.DestinationCountry;
                    profile.DestinationIsoCode = cityResponse.Country.IsoCode ?? profile.DestinationIsoCode;
                    profile.DestinationState = cityResponse.MostSpecificSubdivision.Name ?? profile.DestinationState;
                    profile.DestinationCity = cityResponse.City.Name ?? profile.DestinationCity;
                }

                if (_asnReader.TryAsn(targetIpForLookup, out var asnResponse))
                {
                    profile.DestinationOrganization = asnResponse.AutonomousSystemOrganization ?? profile.DestinationOrganization;
                }
            }
            catch
            {
                profile.DestinationCountry = "Lookup Error";
                profile.DestinationIsoCode = "UN";
                profile.DestinationState = "Lookup Error";
                profile.DestinationCity = "Lookup Error";
                profile.DestinationOrganization = "Lookup Error";
            }
        }

        private void ApplyKnownServerTags(ModelMapping profile, string targetIpForLookup)
        {
            if (IsPrivateIp(targetIpForLookup))
            {
                profile.IsKnownTraffic = true;
                profile.KnownServerTagging = "Internal Network";
                return;
            }

            //if maxMind successfully updated the DestinationOrganization away from errors
            if (!string.IsNullOrEmpty(profile.DestinationOrganization) &&
                profile.DestinationOrganization != "Public Internet (Organization Unavailable)" &&
                profile.DestinationOrganization != "Lookup Error")
            {
                profile.IsKnownTraffic = true;
                //maxmind makes a destination tagging for us
                profile.KnownServerTagging = profile.DestinationOrganization;
                return;
            }

            //check if it's hitting a known public port as a fallback
            if (profile.DestinationPort.HasValue && _knownServicePorts.Contains(profile.DestinationPort.Value))
            {
                profile.IsKnownTraffic = true;
                profile.KnownServerTagging = "Repuatable Server";
                return;
            }

            // Default
            profile.IsKnownTraffic = false;
            profile.KnownServerTagging = "Unclassified";
        }

        private string DetermineGeoLookupTargetAndDirection(ModelMapping packetProfile)
        {
            bool isSourceAddressPrivate = IsPrivateIp(packetProfile.SourceIP);
            bool isDestinationAddressPrivate = IsPrivateIp(packetProfile.DestIP);

            if (isSourceAddressPrivate && !isDestinationAddressPrivate)
            {
                packetProfile.TrafficDirection = "Outbound";
                return packetProfile.DestIP;
            }
            
            if (!isSourceAddressPrivate && isDestinationAddressPrivate)
            {
                packetProfile.TrafficDirection = "Inbound";
                return packetProfile.SourceIP;
            }
            
            if (isSourceAddressPrivate && isDestinationAddressPrivate)
            {
                packetProfile.TrafficDirection = "LAN";
                return packetProfile.DestIP;
            }

            packetProfile.TrafficDirection = "Public";
            return packetProfile.DestIP;
        }

        private static bool IsPrivateIp(string ipAddress)
        {
            if (!IPAddress.TryParse(ipAddress, out IPAddress? parsedIpAddress)) return false;

            if (IPAddress.IsLoopback(parsedIpAddress)) return true;

            if (parsedIpAddress.AddressFamily == AddressFamily.InterNetwork)
            {
                var ipv4Bytes = parsedIpAddress.GetAddressBytes();

                //obviously private addressing needs to be accounted for.
                if (ipv4Bytes[0] == 10) return true;
                if (ipv4Bytes[0] == 172 && ipv4Bytes[1] >= 16 && ipv4Bytes[1] <= 31) return true;
                if (ipv4Bytes[0] == 192 && ipv4Bytes[1] == 168) return true;

                //APIPA (usually not neccesary but just for edge cases)
                if (ipv4Bytes[0] == 169 && ipv4Bytes[1] == 254) return true;

                //checking for local subnet broadcasts.
                if (ipv4Bytes[0] == 224 && ipv4Bytes[1] == 0 && ipv4Bytes[2] == 0) return true;
            }

            if (parsedIpAddress.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (parsedIpAddress.IsIPv6LinkLocal || parsedIpAddress.IsIPv6SiteLocal || parsedIpAddress.IsIPv6UniqueLocal) return true;

                //this checks for ipv6 multicast addressing that might be mistaken for public if not properly accounted for.
                if (parsedIpAddress.IsIPv6Multicast)
                {
                    var ipv6Bytes = parsedIpAddress.GetAddressBytes();
                    var multicastScopeValue = ipv6Bytes[1] & 0x0F; // low nibble
                    if (multicastScopeValue is >= 0x1 and <= 0x5) return true;
                }
            }

            return false;
        }

        private static string ResolveDataDirectory()
        {
            var currentDirectory = new DirectoryInfo(AppContext.BaseDirectory);

            while (currentDirectory != null)
            {
                var candidateDataDirectory = Path.Combine(currentDirectory.FullName, "IP Geo-MapperData");
                if (Directory.Exists(candidateDataDirectory)) return candidateDataDirectory;
                
                currentDirectory = currentDirectory.Parent;
            }

            return "IP Geo-MapperData";
        }
    }
}
