using System;
using System.Text.RegularExpressions;
namespace CertExamStudio_V2._0;
internal static class TopologyExportIdentity
{
    internal static string Format(string exam,string practice,string question)
    {
        if(!int.TryParse(exam,out int e)||e<1||!int.TryParse(question,out int q)||q<1)return "";
        string name=Regex.Replace(practice.Trim(),@"[^\p{L}\p{Nd}_-]+","-");
        name=Regex.Replace(name,@"-+","-").Trim('-','_');
        name=Regex.Replace(name,@"(?i)(?<=-)test(?=-|$)","Test");
        if(name.Length==0)name="Unknown";
        return $"E{e}-{name}-Q{q}";
    }
}
