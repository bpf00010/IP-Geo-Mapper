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
            var rawCapture = packetCapture.GetPacket();
            var parsedPacket = Packet.ParsePacket(rawCapture.LinkLayerType, rawCapture.Data);

            var ethernetHeader = parsedPacket.Extract<EthernetPacket>();
            var ipHeader = parsedPacket.Extract<IPPacket>();

            //creating a way to stop anayze if its not even a packet thats useful
            if (ethernetHeader == null || ipHeader == null)
            {
                return; 
            }

            var packetProfile = new ModelMapping
            {
                SourceMac = ethernetHeader.SourceHardwareAddress.ToString(),
                DestinationMac = ethernetHeader.DestinationHardwareAddress.ToString(),
                SourceIP = ipHeader.SourceAddress.ToString(),
                DestIP = ipHeader.DestinationAddress.ToString(),
                Protocol = (int)ipHeader.Protocol,
                TimeStampFromPAcket = rawCapture.Timeval.Date,
                Legnth = ipHeader.TotalLength 
            };

            //variables to detceet if its tcp/udp
            var tcpHeader = parsedPacket.Extract<TcpPacket>();
            var udpHeader = parsedPacket.Extract<UdpPacket>();

            if (tcpHeader != null)
            {
                DetermineApplicationFromTransport(tcpHeader.SourcePort, tcpHeader.DestinationPort, packetProfile);
            }
            else if (udpHeader != null)
            {
                DetermineApplicationFromTransport(udpHeader.SourcePort, udpHeader.DestinationPort, packetProfile);
            }
            else
            {
                packetProfile.ApplicationDataType = _knownIpProtocols.GetValueOrDefault((int)ipHeader.Protocol, $"IP-{(int)ipHeader.Protocol}");
            }

            var targetIpForLookup = DetermineGeoLookupTargetAndDirection(packetProfile);
            
            //Just enrich with maxmind on the packet profiel
            EnrichWithGeoData(packetProfile, targetIpForLookup);
            
            //Provide server tags
            ApplyKnownServerTags(packetProfile, targetIpForLookup);

            _aggregator.AddPacket(packetProfile); 
        }

        private void DetermineApplicationFromTransport(int sourcePort, int destinationPort, ModelMapping profile)
        {
            profile.SourcePort = sourcePort;
            profile.DestinationPort = destinationPort;

            if (_knownPorts.TryGetValue(destinationPort, out var targetApp))
            {
                profile.ApplicationDataType = targetApp;
            }
            else if (_knownPorts.TryGetValue(sourcePort, out var sourceApp))
            {
                profile.ApplicationDataType = sourceApp;
            }
            else
            {
                profile.ApplicationDataType = "Unknown";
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

            // If MaxMind successfully updated the DestinationOrganization away from the default/error states
            if (!string.IsNullOrEmpty(profile.DestinationOrganization) &&
                profile.DestinationOrganization != "Public Internet (Organization Unavailable)" &&
                profile.DestinationOrganization != "Lookup Error")
            {
                profile.IsKnownTraffic = true;
                // Just use exactly what MaxMind reported as the tag
                profile.KnownServerTagging = profile.DestinationOrganization;
                return;
            }

            // Check if it's hitting a known public port as a fallback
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

        private string DetermineGeoLookupTargetAndDirection(ModelMapping profile)
        {
            bool isSourcePrivate = IsPrivateIp(profile.SourceIP);
            bool isDestinationPrivate = IsPrivateIp(profile.DestIP);

            if (isSourcePrivate && !isDestinationPrivate)
            {
                profile.TrafficDirection = "Outbound";
                return profile.DestIP;
            }
            
            if (!isSourcePrivate && isDestinationPrivate)
            {
                profile.TrafficDirection = "Inbound";
                return profile.SourceIP;
            }
            
            if (isSourcePrivate && isDestinationPrivate)
            {
                profile.TrafficDirection = "LAN";
                return profile.DestIP;
            }

            profile.TrafficDirection = "Public";
            return profile.DestIP;
        }

        private static bool IsPrivateIp(string ipAddress)
        {
            if (!IPAddress.TryParse(ipAddress, out IPAddress? ip)) return false;

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var bytes = ip.GetAddressBytes();
                
                if (bytes[0] == 10) return true;
                if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
                if (bytes[0] == 192 && bytes[1] == 168) return true;
            }

            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal;
            }

            return false;
        }

        private static string ResolveDataDirectory()
        {
            var directoryCursor = new DirectoryInfo(AppContext.BaseDirectory);

            while (directoryCursor != null)
            {
                var candidatePath = Path.Combine(directoryCursor.FullName, "IP Geo-MapperData");
                if (Directory.Exists(candidatePath)) return candidatePath;
                
                directoryCursor = directoryCursor.Parent;
            }

            return "IP Geo-MapperData";
        }
    }
}
