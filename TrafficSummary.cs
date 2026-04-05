using System;
using System.Collections.Generic;
using System.Text;

namespace IP_Geo_MapperCore
{
    public class TrafficSummary
    {

        //this class represents the second by second traffic. It will hold mbps, total bytes, tallies up the protocols and the location /asn information for the traffic.

        public DateTime TimeStampUtc { get; set; }
        public long IntervalBytes { get; set; }
        public int IntervalPackets { get; set; }

        public long AllTimeBytes { get; set; }
        public int AllTimePackets { get; set; }

        public double CurrentMbps { get; set; }



        //dictionaries from the Analysis class map to a strign comparer to hold value
        public Dictionary<string, long> ProtocolBytes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> DirectionCounts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> CountryCounts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

        public List<ModelMapping> TrafficSummaries { get; set; } = new List<ModelMapping>();




    }
}
