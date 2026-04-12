using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Timers;

namespace IP_Geo_MapperCore
{
    public class TrafficAggregator : IDisposable
    {
        //setup the variables we need from other classe to hold summaries.
        private readonly ConcurrentQueue<ModelMapping> _trafficSummaries = new();
        private readonly ConcurrentQueue<ModelMapping> _recentTrafficSummaries = new();
        //capture a total for display
        private readonly Dictionary<string, long> _allTimeCatpureBytes = new(StringComparer.OrdinalIgnoreCase);

        public readonly object _sync = new();

        private readonly System.Timers.Timer _uiUpdateTimer;
        //setup all time variables hold total display
        private long _allTimeBytes = 0;
        private int _allTimePackets = 0;

        private const int MaxRows = 22000; //max number of rows to keep/saves on memory. 20k dedicated to non lan 1k for lan. 

        private TrafficSummary _latestTrafficSummary = new TrafficSummary();

        public event Action<TrafficSummary>? UpdateTrafficSummary;

        public TrafficAggregator()
        //setting up the ui timers in const
        {
            _uiUpdateTimer = new System.Timers.Timer(1000); //updating every 1000 ms or 1 second
            _uiUpdateTimer.Elapsed += CompileSummary;
            _uiUpdateTimer.AutoReset = true;
            _uiUpdateTimer.Start();
        }

        public void AddPacket(ModelMapping packet)
        {
            if (packet == null)
            {
                return;
            }

            _trafficSummaries.Enqueue(packet);
        }

        public TrafficSummary GetLatestSummary()
        {
            lock (_sync)
            {
                return _latestTrafficSummary;
            }
        }

        public void Reset()
        {
            while (_trafficSummaries.TryDequeue(out _)) { }
            while (_recentTrafficSummaries.TryDequeue(out _)) { }

            lock (_sync)
            {
                _allTimeCatpureBytes.Clear();
                _allTimeBytes = 0;
                _allTimePackets = 0;

                _latestTrafficSummary = new TrafficSummary
                {
                    TimeStampUtc = DateTime.UtcNow,
                    ProtocolBytes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase),
                    DirectionCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
                    CountryCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
                    TrafficSummaries = new List<ModelMapping>()
                };
            }

            UpdateTrafficSummary?.Invoke(GetLatestSummary());
        }

        private void CompileSummary(object? sender, ElapsedEventArgs e)
        {
            long intervalBytes = 0;
            int intervalPackets = 0;

            var intervalDirectionCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var intervalCountryCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            while (_trafficSummaries.TryDequeue(out var packet))
            {
                intervalBytes += packet.Legnth;
                intervalPackets++;

                //all time protocol numbers. 
                var protocol = string.IsNullOrWhiteSpace(packet.ApplicationDataType) ? "Unknown" : packet.ApplicationDataType;
                lock (_sync)
                {
                    _allTimeCatpureBytes.TryGetValue(protocol, out var currentBytes);
                    _allTimeCatpureBytes[protocol] = currentBytes + packet.Legnth;
                }

                //setup the counts for direction country, unkown gets a seperate tagging based on the anylsis.cs
                var direction = string.IsNullOrWhiteSpace(packet.TrafficDirection) ? "Unknown" : packet.TrafficDirection;
                var country = string.IsNullOrWhiteSpace(packet.DestinationCountry) ? "Unknown Country" : packet.DestinationCountry;

                intervalDirectionCounts.TryGetValue(direction, out var directionCount);
                intervalDirectionCounts[direction] = directionCount + 1;

                intervalCountryCounts.TryGetValue(country, out var countryCount);
                intervalCountryCounts[country] = countryCount + 1;

                //keeping track of recents based on modemapping
                _recentTrafficSummaries.Enqueue(packet);
            }

            while (_recentTrafficSummaries.Count > MaxRows)
            {
                _recentTrafficSummaries.TryDequeue(out _);
            }

            // if no data ever, skip noisy updates
            if (intervalPackets == 0 && _allTimePackets == 0)
            {
                return;
            }

            TrafficSummary summary;
            lock (_sync)
            {
                //constructor setup the _alltime variables, interval gets updated via loop then set to summar.y
                _allTimeBytes += intervalBytes;
                _allTimePackets += intervalPackets;


                //summary the varriable gets set to a new object of Traffic Summary. Keeps all relevant data for display. See TrafficSummary.cs for more details on object
                summary = new TrafficSummary
                {
                    TimeStampUtc = DateTime.UtcNow,
                    IntervalBytes = intervalBytes,
                    IntervalPackets = intervalPackets,

                    AllTimeBytes = _allTimeBytes,
                    AllTimePackets = _allTimePackets,

                    
                    CurrentMbps = (intervalBytes * 8d) / 1_000_000d,
                    //an easy way to setup the protocol dictionary so I just copied it here for now.
                    ProtocolBytes = new Dictionary<string, long>(_allTimeCatpureBytes, StringComparer.OrdinalIgnoreCase),

                    
                    DirectionCounts = intervalDirectionCounts,
                    CountryCounts = intervalCountryCounts,


                    //unique way to set the traffic summaries, taking 10000 rows ordered by timestamp and provide them for later displaying
                    TrafficSummaries = _recentTrafficSummaries
                        .ToArray()
                        .OrderByDescending(x => x.TimeStampFromPAcket)
                        .Take(10000)
                        .ToList()
                };
                //variable to hold the last snapshot for display.
                _latestTrafficSummary = summary;
            }
            //event that Blazor UI can take in for updates
            UpdateTrafficSummary?.Invoke(summary);
        }

        public void Dispose()
        {
            _uiUpdateTimer.Stop();
            _uiUpdateTimer.Elapsed -= CompileSummary;
            _uiUpdateTimer.Dispose();
        }
    }
}
