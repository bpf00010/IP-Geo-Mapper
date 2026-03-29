using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json.Serialization;

namespace IP_Geo_MapperCore
{
    public class ModelMapping
    {


        //getters and setters for the Analysis and other classes to be used by web app dashbaord 

        public string SourceMac { get; set; }
        public string DestinationMac { get; set; }
        public string SourceIP { get; set; }
        public string DestIP { get; set; }
        public int? SourcePort { get; set; }
        public int? DestinationPort { get; set; }
        public int Protocol { get; set; }
        public int Legnth { get; set; }

        public string ApplicationDataType { get; set; }

        public DateTime TimeStampFromPAcket { get; set; }







        public string DestinationCountry { get; set; }
        public string DestinationIsoCode { get; set; }
        public string DestinationState { get; set; }
        public string DestinationCity { get; set; }
        public string DestinationOrganization { get; set; }
        public string TrafficDirection { get; set; }





        public bool IsKnownTraffic { get; set; }
        public string KnownServerTagging { get; set; }


        //for the DeepIpProfile class
        [JsonPropertyName("query")]
        public string? Query { get; set; }
        [JsonPropertyName("status")]
        public string? Status { get; set; }
        [JsonPropertyName("message")]
        public string Message { get; set; }
        [JsonPropertyName("country")]
        public string? Country { get; set; }
        [JsonPropertyName("countryCode")]
        public string? CountryCode { get; set; }
        [JsonPropertyName("region")]
        public string? Region { get; set; }
        [JsonPropertyName("regionName")]
        public string? RegionName { get; set; }
        [JsonPropertyName("city")]
        public string? City { get; set; }
        [JsonPropertyName("zip")]
        public string? Zip { get; set; }
        [JsonPropertyName("lat")]
        public double? Lat { get; set; }
        [JsonPropertyName("lon")]
        public double? Long { get; set; }
        [JsonPropertyName("timezone")]
        public string? Timezone { get; set; }
        [JsonPropertyName("isp")]
        public string? Isp { get; set; }
        [JsonPropertyName("org")]
        public string? Org { get; set; }
        [JsonPropertyName("as")]
        public string OrgCode { get; set; }





















    }
}
