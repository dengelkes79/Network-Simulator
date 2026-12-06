using System;
using System.Collections.Generic;

namespace CertExamStudio_V2._0;

internal sealed record TelnetChunk(byte[] Data,byte[][] Replies);
// Incremental NVT negotiation; an IAC sequence may span arbitrary TCP reads.
internal sealed class TopologyTelnetCodec
{
    private readonly bool _server;
    internal TopologyTelnetCodec(bool server=false)=>_server=server;
    private int _state,_command;
    private bool _carriageReturn;
    private readonly Dictionary<byte,bool> _remote=new(),_local=new();
    internal TelnetChunk Feed(ReadOnlySpan<byte> bytes)
    {
        var data=new List<byte>();var replies=new List<byte[]>();
        void Text(byte b){if(b==0&&_carriageReturn){_carriageReturn=false;return;}data.Add(b);_carriageReturn=b==13;}
        foreach(byte b in bytes)
        {
            if(_state==0){if(b==255)_state=1;else Text(b);}
            else if(_state==1)
            {
                if(b==255){Text(255);_state=0;}
                else if(b is 251 or 252 or 253 or 254){_command=b;_state=2;}
                else _state=b==250?3:0;
            }
            else if(_state==2)
            {
                if(_command==251)
                {
                    bool allow=_server?b==3:b is 1 or 3;
                    if(!_remote.TryGetValue(b,out bool previous)||previous!=allow)replies.Add(new byte[]{255,(byte)(allow?253:254),b});
                    _remote[b]=allow;
                }
                else if(_command==252){if(_remote.GetValueOrDefault(b))replies.Add(new byte[]{255,254,b});_remote.Remove(b);}
                else if(_command==253)
                {
                    bool allow=_server?b is 1 or 3:b is 3 or 31;
                    if(!_local.TryGetValue(b,out bool previous)||previous!=allow)
                    {
                        replies.Add(new byte[]{255,(byte)(allow?251:252),b});
                        if(b==31&&!_server)replies.Add(new byte[]{255,250,31,0,120,0,32,255,240});
                    }
                    _local[b]=allow;
                }
                else if(_command==254){if(_local.GetValueOrDefault(b))replies.Add(new byte[]{255,252,b});_local.Remove(b);}
                _state=0;
            }
            else if(_state==3){if(b==255)_state=4;}
            else if(_state==4)_state=b==240?0:3;
        }
        return new(data.ToArray(),replies.ToArray());
    }
    internal static byte[] Escape(ReadOnlySpan<byte> bytes)
    {var result=new List<byte>();foreach(byte b in bytes){result.Add(b);if(b==255)result.Add(b);}return result.ToArray();}
}
