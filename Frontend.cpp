#ifndef _WIN32
#error This GUI version needs Windows and Visual Studio.
#endif

#define _HAS_STD_BYTE 0

#include<iostream>
#include<string>
#include<cstdlib>
#include<ctime>
#include<cmath>
#include<fstream>
#include<windows.h>
#include<objidl.h>
#include<gdiplus.h>

#ifdef _MSC_VER
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(linker, "/SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup")
#endif

using namespace std;
using namespace Gdiplus;

const int TypeLoginFail = 1;
const int TypeLoginOk = 2;
const int TypePortProbe = 3;
const int TypeFileTransfer = 4;
const int TypeConnection = 5;

const int RuleBruteForce = 0;
const int RuleCompromise = 1;
const int RulePortScan = 2;
const int RuleExfiltration = 3;
const int RuleBlacklist = 4;
const int RuleOffHours = 5;

const int DecisionDismiss = 1;
const int DecisionEscalate = 2;
const int DecisionBlock = 3;

const int IdNone = 0;
const int ButtonNormal = 1;
const int ButtonDemo = 2;
const int ButtonBrute = 3;
const int ButtonScan = 4;
const int ButtonExfil = 5;
const int ButtonBlacklist = 6;
const int ButtonOffHours = 7;
const int ButtonLateral = 8;
const int ButtonProcess = 9;
const int ButtonReview = 10;
const int ButtonUndo = 11;
const int ButtonDismiss = 12;
const int ButtonEscalate = 13;
const int ButtonBlock = 14;
const int ButtonDefer = 15;
const int HitUnblock = 16;
const int HitNode = 17;
const int ButtonLive = 18;
const int ButtonExport = 19;
const int ButtonReset = 20;

const int ViewCommand = 0;
const int ViewThreats = 1;
const int ViewRadar = 2;
const int ViewIntel = 3;
const int ViewSimLogs = 4;
const int ViewCount = 5;

const int HitView = 30;
const int HitBucket = 31;
const int ButtonClearPath = 32;
const int ButtonToggleBlockNode = 33;
const int ButtonTheme = 34;
const int HitHeapNode = 35;
const int ButtonAutoPilot = 36;
const int ButtonAutoTrace = 37;
const int HitAlertRow = 38;

float SmallerOf(float First, float Second)
{
	if (First < Second)
	{
		return First;
	}
	return Second;
}

float LargerOf(float First, float Second)
{
	if (First > Second)
	{
		return First;
	}
	return Second;
}

string TwoDigits(int Number)
{
	if (Number < 10)
	{
		return "0" + to_string(Number);
	}
	return to_string(Number);
}

string FormatTime(int Time)
{
	int Day = Time / 86400 + 1;
	int Hour = (Time % 86400) / 3600;
	int Minute = (Time % 3600) / 60;
	int Second = Time % 60;
	return "D" + to_string(Day) + " " + TwoDigits(Hour) + ":" + TwoDigits(Minute) + ":" + TwoDigits(Second);
}

string RuleName(int Rule)
{
	if (Rule == RuleBruteForce)
	{
		return "Brute Force";
	}
	else if (Rule == RuleCompromise)
	{
		return "Account Compromise";
	}
	else if (Rule == RulePortScan)
	{
		return "Port Scan";
	}
	else if (Rule == RuleExfiltration)
	{
		return "Data Exfiltration";
	}
	else if (Rule == RuleBlacklist)
	{
		return "Blacklisted IP";
	}
	return "Off-Hours Admin Login";
}

string DecisionName(int Decision)
{
	if (Decision == DecisionDismiss)
	{
		return "Dismissed";
	}
	else if (Decision == DecisionEscalate)
	{
		return "Escalated";
	}
	return "IP Blocked";
}

string EventName(int Type)
{
	if (Type == TypeLoginFail)
	{
		return "Login Failed";
	}
	else if (Type == TypeLoginOk)
	{
		return "Login Success";
	}
	else if (Type == TypePortProbe)
	{
		return "Port Probe";
	}
	else if (Type == TypeFileTransfer)
	{
		return "File Transfer";
	}
	return "Connection";
}

wstring Widen(string Text)
{
	wstring Result = L"";
	int Length = (int)Text.length();
	for (int i = 0; i < Length; i++)
	{
		Result = Result + (wchar_t)(unsigned char)Text[i];
	}
	return Result;
}

wstring Fixed2(double Value)
{
	int Rounded = (int)(Value * 100.0 + 0.5);
	return to_wstring(Rounded / 100) + L"." + Widen(TwoDigits(Rounded % 100));
}

float Hash01(int Number)
{
	unsigned int X = (unsigned int)Number * 2654435761u;
	X ^= X >> 15;
	X *= 2246822519u;
	X ^= X >> 13;
	return (float)(X & 0xFFFF) / 65535.0f;
}

class Event
{
public:
	int Id;
	int Time;
	int Type;
	int Port;
	int SizeMB;
	string Source;
	string Destination;
	string User;
	Event()
	{
		Id = 0;
		Time = 0;
		Type = TypeConnection;
		Port = 0;
		SizeMB = 0;
		Source = "";
		Destination = "";
		User = "";
	}
};

class Alert
{
public:
	int Id;
	int Time;
	int Severity;
	int Priority;
	int BasePriority;
	int Rule;
	string Offender;
	string Victim;
	string Description;
	Alert()
	{
		Id = 0;
		Time = 0;
		Severity = 0;
		Priority = 0;
		BasePriority = 0;
		Rule = 0;
		Offender = "";
		Victim = "";
		Description = "";
	}
	bool IsHigherThan(Alert& Other)
	{
		if (Priority != Other.Priority)
		{
			return Priority > Other.Priority;
		}
		return Id < Other.Id;
	}
};

class EventQueue
{
public:
	Event Items[500];
	int Front;
	int Count;
	EventQueue()
	{
		Front = 0;
		Count = 0;
	}
	bool Enqueue(Event E)
	{
		if (Count == 500)
		{
			return false;
		}
		Items[(Front + Count) % 500] = E;
		Count++;
		return true;
	}
	bool Dequeue(Event& E)
	{
		if (Count == 0)
		{
			return false;
		}
		E = Items[Front];
		Front = (Front + 1) % 500;
		Count--;
		return true;
	}
	bool IsEmpty()
	{
		return Count == 0;
	}
	int Size()
	{
		return Count;
	}
	int FreeSpace()
	{
		return 500 - Count;
	}
	void Clear()
	{
		Front = 0;
		Count = 0;
	}
};

class IntQueue
{
public:
	int Items[100];
	int Front;
	int Count;
	IntQueue()
	{
		Front = 0;
		Count = 0;
	}
	void Enqueue(int Value)
	{
		if (Count == 100)
		{
			Front = (Front + 1) % 100;
			Count--;
		}
		Items[(Front + Count) % 100] = Value;
		Count++;
	}
	bool Dequeue(int& Value)
	{
		if (Count == 0)
		{
			return false;
		}
		Value = Items[Front];
		Front = (Front + 1) % 100;
		Count--;
		return true;
	}
	int PeekFront()
	{
		return Items[Front];
	}
	int At(int Index)
	{
		return Items[(Front + Index) % 100];
	}
	bool IsEmpty()
	{
		return Count == 0;
	}
	int Size()
	{
		return Count;
	}
	void Clear()
	{
		Front = 0;
		Count = 0;
	}
};

class LogQueue
{
public:
	string Lines[100];
	int Front;
	int Count;
	LogQueue()
	{
		Front = 0;
		Count = 0;
	}
	void Add(string Line)
	{
		if (Count == 100)
		{
			Front = (Front + 1) % 100;
			Count--;
		}
		Lines[(Front + Count) % 100] = Line;
		Count++;
	}
	string At(int Index)
	{
		return Lines[(Front + Index) % 100];
	}
	int Size()
	{
		return Count;
	}
	void Clear()
	{
		Front = 0;
		Count = 0;
	}
};

class IntStack
{
public:
	int Items[100];
	int Top;
	IntStack()
	{
		Top = 0;
	}
	bool Push(int Value)
	{
		if (Top == 100)
		{
			return false;
		}
		Items[Top++] = Value;
		return true;
	}
	bool Pop(int& Value)
	{
		if (Top == 0)
		{
			return false;
		}
		Value = Items[--Top];
		return true;
	}
	int Size()
	{
		return Top;
	}
};

class Action
{
public:
	int Type;
	Alert Saved;
	string Ip;
	bool WasBlocked;
	Action()
	{
		Type = DecisionDismiss;
		Ip = "";
		WasBlocked = false;
	}
};

class ActionStack
{
public:
	Action Items[200];
	int Top;
	ActionStack()
	{
		Top = 0;
	}
	bool Push(Action A)
	{
		if (Top == 200)
		{
			for (int i = 1; i < 200; i++)
			{
				Items[i - 1] = Items[i];
			}
			Top--;
		}
		Items[Top++] = A;
		return true;
	}
	bool Pop(Action& A)
	{
		if (Top == 0)
		{
			return false;
		}
		A = Items[--Top];
		return true;
	}
	bool IsEmpty()
	{
		return Top == 0;
	}
	int Size()
	{
		return Top;
	}
	void Clear()
	{
		Top = 0;
	}
};

class AlertHeap
{
public:
	Alert Items[200];
	int Count;
	AlertHeap()
	{
		Count = 0;
	}
	void HeapifyUp(int Index)
	{
		while (Index > 0)
		{
			int Parent = (Index - 1) / 2;
			if (Items[Index].IsHigherThan(Items[Parent]))
			{
				Alert Temp = Items[Index];
				Items[Index] = Items[Parent];
				Items[Parent] = Temp;
				Index = Parent;
			}
			else
			{
				break;
			}
		}
	}
	void HeapifyDown(int Index)
	{
		while (true)
		{
			int Left = 2 * Index + 1;
			int Right = 2 * Index + 2;
			int Largest = Index;
			if (Left < Count && Items[Left].IsHigherThan(Items[Largest]))
			{
				Largest = Left;
			}
			if (Right < Count && Items[Right].IsHigherThan(Items[Largest]))
			{
				Largest = Right;
			}
			if (Largest == Index)
			{
				break;
			}
			Alert Temp = Items[Index];
			Items[Index] = Items[Largest];
			Items[Largest] = Temp;
			Index = Largest;
		}
	}
	bool Insert(Alert A)
	{
		if (Count == 200)
		{
			return false;
		}
		Items[Count] = A;
		HeapifyUp(Count);
		Count++;
		return true;
	}
	bool ExtractMax(Alert& A)
	{
		if (Count == 0)
		{
			return false;
		}
		A = Items[0];
		Items[0] = Items[Count - 1];
		Count--;
		if (Count > 0)
		{
			HeapifyDown(0);
		}
		return true;
	}
	int Height()
	{
		int Levels = 0;
		int Remaining = Count;
		while (Remaining > 0)
		{
			Levels++;
			Remaining = Remaining / 2;
		}
		return Levels;
	}
	int ApplyAging(int Now)
	{
		if (Count == 0)
		{
			return 0;
		}
		int Changed = 0;
		for (int i = 0; i < Count; i++)
		{
			int Boost = ((Now - Items[i].Time) / 600) * 5;
			if (Boost < 0)
			{
				Boost = 0;
			}
			if (Boost > 30)
			{
				Boost = 30;
			}
			int Updated = Items[i].BasePriority + Boost;
			if (Updated != Items[i].Priority)
			{
				Items[i].Priority = Updated;
				Changed++;
			}
		}
		if (Changed > 0)
		{
			for (int i = Count / 2 - 1; i >= 0; i--)
			{
				HeapifyDown(i);
			}
		}
		return Changed;
	}
	void Clear()
	{
		Count = 0;
	}
};

class IPProfile
{
public:
	IntQueue FailWindow;
	IntQueue ProbeTimes;
	IntQueue ProbePorts;
	int LastAlert[6];
	int AlertCount;
	int RiskScore;
	int TotalEvents;
	int Dropped;
	bool Blocked;
	bool Blacklisted;
	bool Critical;
	IPProfile()
	{
		for (int i = 0; i < 6; i++)
		{
			LastAlert[i] = -100000;
		}
		AlertCount = 0;
		RiskScore = 0;
		TotalEvents = 0;
		Dropped = 0;
		Blocked = false;
		Blacklisted = false;
		Critical = false;
	}
};

class ProfileNode
{
public:
	string Key;
	IPProfile Data;
	ProfileNode* Next;
	ProfileNode(string Name)
	{
		Key = Name;
		Next = nullptr;
	}
};

class ProfileTable
{
public:
	ProfileNode* Buckets[53];
	int Count;
	ProfileTable()
	{
		for (int i = 0; i < 53; i++)
		{
			Buckets[i] = nullptr;
		}
		Count = 0;
	}
	int Hash(string Key)
	{
		unsigned long Value = 5381;
		int Length = (int)Key.length();
		for (int i = 0; i < Length; i++)
		{
			Value = Value * 33 + (unsigned char)Key[i];
		}
		return (int)(Value % 53);
	}
	IPProfile* Find(string Key)
	{
		ProfileNode* Temp = Buckets[Hash(Key)];
		while (Temp != nullptr)
		{
			if (Temp->Key == Key)
			{
				return &Temp->Data;
			}
			Temp = Temp->Next;
		}
		return nullptr;
	}
	IPProfile* GetOrCreate(string Key)
	{
		IPProfile* Existing = Find(Key);
		if (Existing != nullptr)
		{
			return Existing;
		}
		int Index = Hash(Key);
		ProfileNode* NewNode = new ProfileNode(Key);
		NewNode->Next = Buckets[Index];
		Buckets[Index] = NewNode;
		Count++;
		return &NewNode->Data;
	}
	int LongestChain()
	{
		int Longest = 0;
		for (int i = 0; i < 53; i++)
		{
			int Length = 0;
			ProfileNode* Temp = Buckets[i];
			while (Temp != nullptr)
			{
				Length++;
				Temp = Temp->Next;
			}
			if (Length > Longest)
			{
				Longest = Length;
			}
		}
		return Longest;
	}
	double LoadFactor()
	{
		return (double)Count / 53.0;
	}
	int CollectBlocked(string Names[], int Max)
	{
		int Total = 0;
		for (int i = 0; i < 53; i++)
		{
			ProfileNode* Temp = Buckets[i];
			while (Temp != nullptr)
			{
				if (Temp->Data.Blocked)
				{
					if (Total < Max)
					{
						Names[Total] = Temp->Key;
					}
					Total++;
				}
				Temp = Temp->Next;
			}
		}
		return Total;
	}
	void Clear()
	{
		for (int i = 0; i < 53; i++)
		{
			ProfileNode* Temp = Buckets[i];
			while (Temp != nullptr)
			{
				ProfileNode* Next = Temp->Next;
				delete Temp;
				Temp = Next;
			}
			Buckets[i] = nullptr;
		}
		Count = 0;
	}
	~ProfileTable()
	{
		Clear();
	}
};

class Edge
{
public:
	int To;
	int Count;
	Edge* Next;
	Edge(int Target)
	{
		To = Target;
		Count = 1;
		Next = nullptr;
	}
};

class Graph
{
public:
	string Names[50];
	Edge* Adjacency[50];
	int OutDegree[50];
	int InDegree[50];
	int NodeCount;
	Graph()
	{
		NodeCount = 0;
		for (int i = 0; i < 50; i++)
		{
			Adjacency[i] = nullptr;
			OutDegree[i] = 0;
			InDegree[i] = 0;
		}
	}
	int FindNode(string Name)
	{
		for (int i = 0; i < NodeCount; i++)
		{
			if (Names[i] == Name)
			{
				return i;
			}
		}
		return -1;
	}
	int AddNode(string Name)
	{
		int Index = FindNode(Name);
		if (Index != -1)
		{
			return Index;
		}
		if (NodeCount == 50)
		{
			return -1;
		}
		Names[NodeCount] = Name;
		return NodeCount++;
	}
	void AddConnection(string From, string To)
	{
		int A = AddNode(From);
		int B = AddNode(To);
		if (A == -1 || B == -1)
		{
			return;
		}
		Edge* Temp = Adjacency[A];
		while (Temp != nullptr)
		{
			if (Temp->To == B)
			{
				Temp->Count++;
				return;
			}
			Temp = Temp->Next;
		}
		Edge* NewEdge = new Edge(B);
		NewEdge->Next = Adjacency[A];
		Adjacency[A] = NewEdge;
		OutDegree[A]++;
		InDegree[B]++;
	}
	int EdgeCount()
	{
		int Total = 0;
		for (int i = 0; i < NodeCount; i++)
		{
			Total = Total + OutDegree[i];
		}
		return Total;
	}
	int Reachable(int StartIndex, bool Marked[])
	{
		bool Visited[50];
		for (int i = 0; i < 50; i++)
		{
			Visited[i] = false;
			Marked[i] = false;
		}
		IntQueue Q;
		Q.Enqueue(StartIndex);
		Visited[StartIndex] = true;
		int Found = 0;
		int Current;
		while (Q.Dequeue(Current))
		{
			Edge* Temp = Adjacency[Current];
			while (Temp != nullptr)
			{
				if (!Visited[Temp->To])
				{
					Visited[Temp->To] = true;
					Marked[Temp->To] = true;
					Q.Enqueue(Temp->To);
					Found++;
				}
				Temp = Temp->Next;
			}
		}
		return Found;
	}
	int ShortestPath(int S, int T, int Path[])
	{
		bool Visited[50];
		int Parent[50];
		for (int i = 0; i < 50; i++)
		{
			Visited[i] = false;
			Parent[i] = -1;
		}
		IntQueue Q;
		Q.Enqueue(S);
		Visited[S] = true;
		int Current;
		while (Q.Dequeue(Current))
		{
			if (Current == T)
			{
				break;
			}
			Edge* Temp = Adjacency[Current];
			while (Temp != nullptr)
			{
				if (!Visited[Temp->To])
				{
					Visited[Temp->To] = true;
					Parent[Temp->To] = Current;
					Q.Enqueue(Temp->To);
				}
				Temp = Temp->Next;
			}
		}
		if (!Visited[T])
		{
			return 0;
		}
		IntStack Reverse;
		int Node = T;
		while (Node != -1)
		{
			Reverse.Push(Node);
			Node = Parent[Node];
		}
		int Length = 0;
		int Value;
		while (Reverse.Pop(Value))
		{
			Path[Length++] = Value;
		}
		return Length;
	}
	void Clear()
	{
		for (int i = 0; i < NodeCount; i++)
		{
			Edge* Temp = Adjacency[i];
			while (Temp != nullptr)
			{
				Edge* Next = Temp->Next;
				delete Temp;
				Temp = Next;
			}
			Adjacency[i] = nullptr;
			OutDegree[i] = 0;
			InDegree[i] = 0;
			Names[i] = "";
		}
		NodeCount = 0;
	}
	~Graph()
	{
		Clear();
	}
};

class Simulator
{
public:
	int Clock;
	int NextId;
	Simulator()
	{
		Clock = 9 * 3600;
		NextId = 1;
	}
	int Random(int Low, int High)
	{
		return Low + rand() % (High - Low + 1);
	}
	string RandomWorkstation()
	{
		string Names[4] = { "Workstation-1", "Workstation-2", "Workstation-3", "Workstation-4" };
		return Names[rand() % 4];
	}
	string RandomServer()
	{
		string Names[4] = { "WebServer", "AuthServer", "DBServer", "FileServer" };
		return Names[rand() % 4];
	}
	string RandomEmployee()
	{
		string Names[4] = { "alice", "bob", "carol", "dave" };
		return Names[rand() % 4];
	}
	string RandomExternal()
	{
		string Addresses[4] = { "185.220.101.7", "198.51.100.23", "192.0.2.88", "176.113.115.4" };
		return Addresses[rand() % 4];
	}
	void Emit(EventQueue& Q, int Gap, string Source, string Destination, string User, int Type, int Port, int SizeMB)
	{
		Clock = Clock + Gap;
		Event E;
		E.Id = NextId++;
		E.Time = Clock;
		E.Source = Source;
		E.Destination = Destination;
		E.User = User;
		E.Type = Type;
		E.Port = Port;
		E.SizeMB = SizeMB;
		Q.Enqueue(E);
	}
	void NormalTraffic(EventQueue& Q, int Count)
	{
		int Hour = (Clock % 86400) / 3600;
		if (Hour < 8)
		{
			Clock = (Clock / 86400) * 86400 + 9 * 3600;
		}
		for (int i = 0; i < Count; i++)
		{
			int Chance = Random(1, 100);
			int Gap = Random(1, 5);
			string Workstation = RandomWorkstation();
			string Server = RandomServer();
			if (Chance <= 50)
			{
				Emit(Q, Gap, Workstation, Server, RandomEmployee(), TypeConnection, 443, 0);
			}
			else if (Chance <= 75)
			{
				Emit(Q, Gap, Workstation, Server, RandomEmployee(), TypeLoginOk, 22, 0);
			}
			else if (Chance <= 83)
			{
				Emit(Q, Gap, Workstation, Server, RandomEmployee(), TypeLoginFail, 22, 0);
			}
			else if (Chance <= 95)
			{
				Emit(Q, Gap, Workstation, "FileServer", RandomEmployee(), TypeFileTransfer, 445, Random(1, 30));
			}
			else
			{
				Emit(Q, Gap, "WebServer", "DBServer", "svc-web", TypeConnection, 3306, 0);
			}
		}
	}
	void BruteForce(EventQueue& Q, string Attacker, string Target)
	{
		Clock = Clock + Random(5, 15);
		for (int i = 0; i < 8; i++)
		{
			Emit(Q, 2, Attacker, Target, "admin", TypeLoginFail, 22, 0);
		}
		Emit(Q, 2, Attacker, Target, "admin", TypeLoginOk, 22, 0);
	}
	void PortScan(EventQueue& Q, string Attacker, string Target)
	{
		int Ports[12] = { 21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 3306, 3389 };
		Clock = Clock + Random(5, 15);
		for (int i = 0; i < 12; i++)
		{
			Emit(Q, 1, Attacker, Target, "-", TypePortProbe, Ports[i], 0);
		}
	}
	void Exfiltration(EventQueue& Q, string SourceHost, string ExternalDestination)
	{
		Clock = Clock + Random(5, 15);
		Emit(Q, 3, SourceHost, ExternalDestination, "svc-backup", TypeFileTransfer, 443, Random(20, 40));
		Emit(Q, 4, SourceHost, ExternalDestination, "svc-backup", TypeFileTransfer, 443, Random(250, 600));
	}
	void BlacklistedContact(EventQueue& Q, string BadAddress, string Target)
	{
		Clock = Clock + Random(5, 15);
		Emit(Q, 2, BadAddress, Target, "-", TypeConnection, 80, 0);
		Emit(Q, 3, BadAddress, Target, "-", TypeConnection, 443, 0);
	}
	void OffHoursAdmin(EventQueue& Q)
	{
		int Hour = (Clock % 86400) / 3600;
		if (Hour >= 5)
		{
			Clock = (Clock / 86400 + 1) * 86400 + 2 * 3600 + 10 * 60;
		}
		Emit(Q, 5, "Workstation-3", "AuthServer", "admin", TypeLoginOk, 22, 0);
	}
	void LateralMovement(EventQueue& Q, string Attacker, bool IncludeEntry)
	{
		if (IncludeEntry)
		{
			Emit(Q, 5, Attacker, "WebServer", "svc-web", TypeLoginOk, 22, 0);
		}
		Emit(Q, 6, "WebServer", "AuthServer", "svc-web", TypeLoginOk, 22, 0);
		Emit(Q, 6, "WebServer", "DBServer", "svc-web", TypeConnection, 3306, 0);
		Emit(Q, 6, "DBServer", "FileServer", "svc-db", TypeConnection, 445, 0);
	}
	void FullDemo(EventQueue& Q)
	{
		NormalTraffic(Q, 25);
		string Attacker = "185.220.101.7";
		BruteForce(Q, Attacker, "WebServer");
		LateralMovement(Q, Attacker, false);
		PortScan(Q, "198.51.100.23", "AuthServer");
		BlacklistedContact(Q, "91.240.118.172", "WebServer");
		Exfiltration(Q, "FileServer", "203.0.113.77");
		NormalTraffic(Q, 10);
		OffHoursAdmin(Q);
	}
};

class CyberGuard
{
public:
	EventQueue Incoming;
	ProfileTable Profiles;
	AlertHeap Alerts;
	ActionStack Undo;
	Graph Network;
	LogQueue Log;
	Simulator Sim;
	int NextAlertId;
	int LatestTime;
	int EventsProcessed;
	int AlertsRaised;
	int EventsDropped;
	int AutoBlocks;
	int RuleCounts[6];
	CyberGuard()
	{
		LoadDefaults();
		Log.Add("CyberGuard Online. [D] Full Demo  |  [A] AI AutoPilot");
	}
	void LoadDefaults()
	{
		NextAlertId = 1;
		LatestTime = 0;
		EventsProcessed = 0;
		AlertsRaised = 0;
		EventsDropped = 0;
		AutoBlocks = 0;
		for (int i = 0; i < 6; i++)
		{
			RuleCounts[i] = 0;
		}
		Sim.Clock = 9 * 3600;
		Sim.NextId = 1;
		Profiles.GetOrCreate("AuthServer")->Critical = true;
		Profiles.GetOrCreate("DBServer")->Critical = true;
		Profiles.GetOrCreate("FileServer")->Critical = true;
		Profiles.GetOrCreate("45.155.205.9")->Blacklisted = true;
		Profiles.GetOrCreate("91.240.118.172")->Blacklisted = true;
	}
	void Reset()
	{
		Incoming.Clear();
		Alerts.Clear();
		Undo.Clear();
		Network.Clear();
		Profiles.Clear();
		Log.Clear();
		LoadDefaults();
		Log.Add("System reset. All 5 data structures cleared.");
	}
	void RaiseAlert(int Rule, int Severity, string Offender, string Victim, string Description, int Time)
	{
		IPProfile* OffenderProfile = Profiles.GetOrCreate(Offender);
		if (Time - OffenderProfile->LastAlert[Rule] < 60)
		{
			return;
		}
		OffenderProfile->LastAlert[Rule] = Time;
		int RepeatBonus = OffenderProfile->AlertCount * 5;
		if (RepeatBonus > 25)
		{
			RepeatBonus = 25;
		}
		int CriticalBonus = 0;
		IPProfile* VictimProfile = Profiles.Find(Victim);
		if (VictimProfile != nullptr && VictimProfile->Critical)
		{
			CriticalBonus = 20;
		}
		Alert A;
		A.Id = NextAlertId++;
		A.Time = Time;
		A.Rule = Rule;
		A.Severity = Severity;
		A.Priority = Severity * 10 + RepeatBonus + CriticalBonus;
		A.BasePriority = A.Priority;
		A.Offender = Offender;
		A.Victim = Victim;
		A.Description = Description;
		if (!Alerts.Insert(A))
		{
			return;
		}
		AlertsRaised++;
		RuleCounts[Rule]++;
		OffenderProfile->AlertCount++;
		OffenderProfile->RiskScore = OffenderProfile->RiskScore + Severity * 5;
		Log.Add("[ALERT #" + to_string(A.Id) + "] PRIO " + to_string(A.Priority) + " // " + RuleName(Rule) + " (" + Offender + " -> " + Victim + ")");
		if (OffenderProfile->RiskScore >= 120 && !OffenderProfile->Blocked && !OffenderProfile->Critical)
		{
			OffenderProfile->Blocked = true;
			AutoBlocks++;
			Log.Add("[AUTO-BLOCK] " + Offender + " neutralized (Risk >= 120)");
		}
	}
	void RemoveOld(IntQueue& Window, int Now, int Seconds)
	{
		while (!Window.IsEmpty() && Window.PeekFront() < Now - Seconds)
		{
			int Old;
			Window.Dequeue(Old);
		}
	}
	void CheckBruteForce(Event& E, IPProfile* Profile)
	{
		Profile->FailWindow.Enqueue(E.Time);
		RemoveOld(Profile->FailWindow, E.Time, 60);
		if (Profile->FailWindow.Size() >= 5)
		{
			RaiseAlert(RuleBruteForce, 6, E.Source, E.Destination, to_string(Profile->FailWindow.Size()) + " failed logins in 60s", E.Time);
		}
	}
	void CheckLoginSuccess(Event& E, IPProfile* Profile)
	{
		RemoveOld(Profile->FailWindow, E.Time, 60);
		if (Profile->FailWindow.Size() >= 5)
		{
			RaiseAlert(RuleCompromise, 9, E.Source, E.Destination, "Login as " + E.User + " after " + to_string(Profile->FailWindow.Size()) + " fails", E.Time);
		}
		Profile->FailWindow.Clear();
		int Hour = (E.Time % 86400) / 3600;
		if ((E.User == "admin" || E.User == "root") && Hour < 5)
		{
			RaiseAlert(RuleOffHours, 5, E.Source, E.Destination, "Privileged login at " + FormatTime(E.Time), E.Time);
		}
	}
	void CheckPortScan(Event& E, IPProfile* Profile)
	{
		Profile->ProbeTimes.Enqueue(E.Time);
		Profile->ProbePorts.Enqueue(E.Port);
		while (!Profile->ProbeTimes.IsEmpty() && Profile->ProbeTimes.PeekFront() < E.Time - 30)
		{
			int Old;
			Profile->ProbeTimes.Dequeue(Old);
			Profile->ProbePorts.Dequeue(Old);
		}
		int Distinct = 0;
		for (int i = 0; i < Profile->ProbePorts.Size(); i++)
		{
			bool SeenBefore = false;
			for (int j = 0; j < i; j++)
			{
				if (Profile->ProbePorts.At(j) == Profile->ProbePorts.At(i))
				{
					SeenBefore = true;
				}
			}
			if (!SeenBefore)
			{
				Distinct++;
			}
		}
		if (Distinct >= 8)
		{
			RaiseAlert(RulePortScan, 5, E.Source, E.Destination, to_string(Distinct) + " distinct ports probed in 30s", E.Time);
		}
	}
	void CheckExfiltration(Event& E)
	{
		if (E.SizeMB >= 100)
		{
			RaiseAlert(RuleExfiltration, 8, E.Source, E.Destination, to_string(E.SizeMB) + " MB exfiltrated from " + E.Source + " to " + E.Destination, E.Time);
		}
	}
	void HandleEvent(Event E)
	{
		EventsProcessed++;
		if (E.Time > LatestTime)
		{
			LatestTime = E.Time;
		}
		IPProfile* SourceProfile = Profiles.Find(E.Source);
		IPProfile* TargetProfile = Profiles.Find(E.Destination);
		bool SourceBlocked = (SourceProfile != nullptr && SourceProfile->Blocked);
		bool TargetBlocked = (TargetProfile != nullptr && TargetProfile->Blocked);
		if (SourceBlocked || TargetBlocked)
		{
			EventsDropped++;
			if (SourceBlocked)
			{
				SourceProfile->Dropped++;
			}
			else
			{
				TargetProfile->Dropped++;
			}
			return;
		}
		IPProfile* Profile = Profiles.GetOrCreate(E.Source);
		Profile->TotalEvents++;
		if (Profile->Blacklisted)
		{
			RaiseAlert(RuleBlacklist, 7, E.Source, E.Destination, "Known malicious IP contact", E.Time);
		}
		if (E.Type == TypeLoginFail)
		{
			CheckBruteForce(E, Profile);
		}
		else if (E.Type == TypeLoginOk)
		{
			CheckLoginSuccess(E, Profile);
			Network.AddConnection(E.Source, E.Destination);
		}
		else if (E.Type == TypePortProbe)
		{
			CheckPortScan(E, Profile);
		}
		else if (E.Type == TypeFileTransfer)
		{
			Network.AddConnection(E.Source, E.Destination);
			CheckExfiltration(E);
		}
		else
		{
			Network.AddConnection(E.Source, E.Destination);
		}
	}
	void ApplyAging()
	{
		int Changed = Alerts.ApplyAging(LatestTime);
		if (Changed > 0)
		{
			Log.Add("[AGING] " + to_string(Changed) + " alert(s) escalated in priority");
		}
	}
	int ProcessAll()
	{
		int Total = 0;
		Event E;
		while (Incoming.Dequeue(E))
		{
			HandleEvent(E);
			Total++;
		}
		return Total;
	}
	void ProcessEvents()
	{
		if (Incoming.IsEmpty())
		{
			return;
		}
		int Before = AlertsRaised;
		int Total = ProcessAll();
		Log.Add("Processed " + to_string(Total) + " events -> " + to_string(AlertsRaised - Before) + " new alerts");
		ApplyAging();
	}
	void GenerateTraffic(int Count)
	{
		if (Incoming.FreeSpace() < Count)
		{
			return;
		}
		Sim.NormalTraffic(Incoming, Count);
		Log.Add("Queued " + to_string(Count) + " normal events");
	}
	void InjectAttack(int Choice)
	{
		if (Incoming.FreeSpace() < 20)
		{
			return;
		}
		if (Choice == 1)
		{
			Sim.BruteForce(Incoming, Sim.RandomExternal(), "WebServer");
			Log.Add("Brute-force payload queued");
		}
		else if (Choice == 2)
		{
			Sim.PortScan(Incoming, Sim.RandomExternal(), "AuthServer");
			Log.Add("Port scan payload queued");
		}
		else if (Choice == 3)
		{
			Sim.Exfiltration(Incoming, "FileServer", "203.0.113.77");
			Log.Add("Exfiltration payload queued");
		}
		else if (Choice == 4)
		{
			Sim.BlacklistedContact(Incoming, "45.155.205.9", "WebServer");
			Log.Add("Blacklist contact queued");
		}
		else if (Choice == 5)
		{
			Sim.OffHoursAdmin(Incoming);
			Log.Add("Off-hours admin payload queued");
		}
		else
		{
			Sim.LateralMovement(Incoming, Sim.RandomExternal(), true);
			Log.Add("Lateral movement payload queued");
		}
	}
	bool RunDemo()
	{
		if (Incoming.FreeSpace() < 80)
		{
			return false;
		}
		Sim.FullDemo(Incoming);
		ProcessEvents();
		return true;
	}
	int GetTopAlerts(Alert Out[], int Max)
	{
		AlertHeap Copy = Alerts;
		int Total = 0;
		Alert A;
		while (Total < Max && Copy.ExtractMax(A))
		{
			Out[Total++] = A;
		}
		return Total;
	}
	bool TakeNextAlert(Alert& A)
	{
		ApplyAging();
		return Alerts.ExtractMax(A);
	}
	bool Defer(Alert A)
	{
		if (!Alerts.Insert(A))
		{
			return false;
		}
		Log.Add("Alert #" + to_string(A.Id) + " deferred to heap");
		return true;
	}
	bool Resolve(Alert A, int Decision)
	{
		Action Act;
		Act.Saved = A;
		Act.Ip = A.Offender;
		Act.Type = Decision;
		if (Decision == DecisionBlock)
		{
			IPProfile* OffenderProfile = Profiles.GetOrCreate(A.Offender);
			Act.WasBlocked = OffenderProfile->Blocked;
			OffenderProfile->Blocked = true;
		}
		Undo.Push(Act);
		Log.Add("Alert #" + to_string(A.Id) + " -> " + DecisionName(Decision));
		return true;
	}
	bool UndoLast()
	{
		Action Act;
		if (!Undo.Pop(Act))
		{
			return false;
		}
		if (!Alerts.Insert(Act.Saved))
		{
			Undo.Push(Act);
			return false;
		}
		if (Act.Type == DecisionBlock)
		{
			Profiles.GetOrCreate(Act.Ip)->Blocked = Act.WasBlocked;
		}
		Log.Add("Undone: Alert #" + to_string(Act.Saved.Id) + " restored");
		return true;
	}
	bool Unblock(string Name)
	{
		IPProfile* Profile = Profiles.Find(Name);
		if (Profile == nullptr || !Profile->Blocked)
		{
			return false;
		}
		Profile->Blocked = false;
		Profile->RiskScore = 0;
		Log.Add(Name + " unblocked");
		return true;
	}
	bool LiveStep()
	{
		if (Alerts.Count >= 150)
		{
			return false;
		}
		if (Incoming.FreeSpace() < 40)
		{
			ProcessAll();
		}
		Sim.NormalTraffic(Incoming, 6);
		if (Sim.Random(1, 100) <= 18)
		{
			InjectAttack(Sim.Random(1, 6));
		}
		ProcessAll();
		ApplyAging();
		return true;
	}
	bool ExportReport(string FileName)
	{
		ofstream Out(FileName.c_str());
		if (!Out)
		{
			return false;
		}
		Out << "CYBERGUARD SYSTEM REPORT" << endl << "========================" << endl << endl;
		Out << "Events processed : " << EventsProcessed << endl;
		Out << "Events dropped   : " << EventsDropped << endl;
		Out << "Alerts raised    : " << AlertsRaised << endl;
		Out << "Alerts pending   : " << Alerts.Count << endl;
		Out << "Alerts reviewed  : " << Undo.Size() << endl;
		Out << "Auto-blocks      : " << AutoBlocks << endl;
		Out << "Profiles tracked : " << Profiles.Count << " (load " << Profiles.LoadFactor() << ", longest chain " << Profiles.LongestChain() << ")" << endl;
		Out << "Graph            : " << Network.NodeCount << " nodes, " << Network.EdgeCount() << " edges" << endl << endl;
		Out << "ALERTS PER RULE" << endl;
		for (int i = 0; i < 6; i++)
		{
			Out << "  " << RuleName(i) << ": " << RuleCounts[i] << endl;
		}
		string Names[12];
		int Blocked = Profiles.CollectBlocked(Names, 12);
		Out << endl << "BLOCKED IPs (" << Blocked << ")" << endl;
		for (int i = 0; i < Blocked && i < 12; i++)
		{
			Out << "  " << Names[i] << endl;
		}
		Alert Top[10];
		int Total = GetTopAlerts(Top, 10);
		Out << endl << "TOP PENDING ALERTS" << endl;
		for (int i = 0; i < Total; i++)
		{
			Out << "  #" << Top[i].Id << " [" << Top[i].Priority << "] " << RuleName(Top[i].Rule) << " : " << Top[i].Offender << " -> " << Top[i].Victim << " (" << Top[i].Description << ")" << endl;
		}
		Out.close();
		return true;
	}
};

Color WithAlpha(Color Source, int Alpha)
{
	if (Alpha < 0)
	{
		Alpha = 0;
	}
	if (Alpha > 255)
	{
		Alpha = 255;
	}
	return Color((BYTE)Alpha, Source.GetR(), Source.GetG(), Source.GetB());
}

float EaseOutCubic(float T)
{
	if (T < 0.0f)
	{
		T = 0.0f;
	}
	if (T > 1.0f)
	{
		T = 1.0f;
	}
	float U = 1.0f - T;
	return 1.0f - U * U * U;
}

Color TierColor(int Priority)
{
	if (Priority >= 120)
	{
		return Color(255, 255, 35, 90);
	}
	else if (Priority >= 90)
	{
		return Color(255, 255, 130, 15);
	}
	else if (Priority >= 70)
	{
		return Color(255, 255, 220, 20);
	}
	return Color(255, 0, 240, 255);
}

void ChamferPath(GraphicsPath& Path, RectF Area, float Cut)
{
	PointF Points[8] = {
		PointF(Area.X + Cut, Area.Y), PointF(Area.GetRight() - Cut, Area.Y),
		PointF(Area.GetRight(), Area.Y + Cut), PointF(Area.GetRight(), Area.GetBottom() - Cut),
		PointF(Area.GetRight() - Cut, Area.GetBottom()), PointF(Area.X + Cut, Area.GetBottom()),
		PointF(Area.X, Area.GetBottom() - Cut), PointF(Area.X, Area.Y + Cut)
	};
	Path.AddPolygon(Points, 8);
}

void HexPath(GraphicsPath& Path, float CenterX, float CenterY, float Radius)
{
	PointF Points[6];
	for (int i = 0; i < 6; i++)
	{
		float Angle = (60.0f * (float)i - 90.0f) * 3.14159265f / 180.0f;
		Points[i] = PointF(CenterX + cosf(Angle) * Radius, CenterY + sinf(Angle) * Radius);
	}
	Path.AddPolygon(Points, 6);
}

void DrawShield(Graphics& G, float CenterX, float CenterY, float Radius, Color Tint, float Pulse)
{
	GraphicsPath Outer;
	HexPath(Outer, CenterX, CenterY, Radius);
	for (int i = 3; i >= 1; i--)
	{
		Pen Halo(WithAlpha(Tint, (int)((14.0f + 10.0f * Pulse) * (float)(4 - i))), 1.8f + (float)i * 2.2f);
		G.DrawPath(&Halo, &Outer);
	}
	LinearGradientBrush Fill(RectF(CenterX - Radius, CenterY - Radius, Radius * 2.0f, Radius * 2.0f), WithAlpha(Tint, 195), WithAlpha(Tint, 35), LinearGradientModeVertical);
	G.FillPath(&Fill, &Outer);
	Pen Border(Tint, 1.8f);
	G.DrawPath(&Border, &Outer);
	GraphicsPath Inner;
	HexPath(Inner, CenterX, CenterY, Radius * 0.54f);
	Pen InnerPen(Color(235, 255, 255, 255), 1.3f);
	G.DrawPath(&InnerPen, &Inner);
	SolidBrush Core(Color(255, 255, 255, 255));
	G.FillEllipse(&Core, CenterX - Radius * 0.14f, CenterY - Radius * 0.14f, Radius * 0.28f, Radius * 0.28f);
}

void Blob(Graphics& G, float CenterX, float CenterY, float Radius, Color Tint, int Alpha)
{
	GraphicsPath Path;
	Path.AddEllipse(CenterX - Radius, CenterY - Radius, Radius * 2.0f, Radius * 2.0f);
	PathGradientBrush Fill(&Path);
	Fill.SetCenterColor(WithAlpha(Tint, Alpha));
	Color Rim = WithAlpha(Tint, 0);
	int Count = 1;
	Fill.SetSurroundColors(&Rim, &Count);
	G.FillPath(&Fill, &Path);
}

void GlowDot(Graphics& G, float CenterX, float CenterY, float Radius, Color Tint, float Pulse)
{
	for (int i = 4; i >= 1; i--)
	{
		float Ring = Radius + (float)i * Radius * 0.55f * (0.7f + 0.5f * Pulse);
		SolidBrush RingBrush(WithAlpha(Tint, 15 + (4 - i) * 11));
		G.FillEllipse(&RingBrush, CenterX - Ring, CenterY - Ring, Ring * 2.0f, Ring * 2.0f);
	}
	SolidBrush Core(Tint);
	G.FillEllipse(&Core, CenterX - Radius, CenterY - Radius, Radius * 2.0f, Radius * 2.0f);
	SolidBrush Highlight(Color(235, 255, 255, 255));
	G.FillEllipse(&Highlight, CenterX - Radius * 0.45f, CenterY - Radius * 0.45f, Radius * 0.7f, Radius * 0.7f);
}

void DrawStarFlare(Graphics& G, float CenterX, float CenterY, float Size, Color Tint)
{
	Pen InnerPen(Color(245, 255, 255, 255), 1.6f);
	Pen OuterPen(WithAlpha(Tint, 195), 2.8f);
	G.DrawLine(&OuterPen, CenterX - Size, CenterY, CenterX + Size, CenterY);
	G.DrawLine(&OuterPen, CenterX, CenterY - Size, CenterX, CenterY + Size);
	G.DrawLine(&InnerPen, CenterX - Size * 0.75f, CenterY, CenterX + Size * 0.75f, CenterY);
	G.DrawLine(&InnerPen, CenterX, CenterY - Size * 0.75f, CenterX, CenterY + Size * 0.75f);
	SolidBrush Core(Color(255, 255, 255, 255));
	G.FillEllipse(&Core, CenterX - 2.5f, CenterY - 2.5f, 5.0f, 5.0f);
}

void HudPanel(Graphics& G, RectF Area, Color Accent, float Cut)
{
	GraphicsPath Path;
	ChamferPath(Path, Area, Cut);
	LinearGradientBrush Fill(Area, Color(214, 10, 15, 32), Color(230, 5, 8, 18), LinearGradientModeVertical);
	G.FillPath(&Fill, &Path);
	G.SetClip(&Path);
	RectF Band(Area.X, Area.Y, Area.Width, 42.0f);
	LinearGradientBrush BandFill(Band, WithAlpha(Accent, 46), WithAlpha(Accent, 0), LinearGradientModeVertical);
	G.FillRectangle(&BandFill, Band);
	float T = (float)((GetTickCount() + (DWORD)(Area.X * 3.0f + Area.Y * 5.0f)) % 4500) / 4500.0f;
	float ScanX = Area.X - 60.0f + (Area.Width + 120.0f) * T;
	RectF Beam(ScanX - 60.0f, Area.Y, 120.0f, 2.5f);
	LinearGradientBrush BeamFill(Beam, Color(0, 255, 255, 255), Color(0, 255, 255, 255), LinearGradientModeHorizontal);
	Color BeamColors[3] = { WithAlpha(Accent, 0), Color(245, 255, 255, 255), WithAlpha(Accent, 0) };
	REAL BeamPositions[3] = { 0.0f, 0.5f, 1.0f };
	BeamFill.SetInterpolationColors(BeamColors, BeamPositions, 3);
	G.FillRectangle(&BeamFill, Beam);
	G.ResetClip();
	Pen Outer(WithAlpha(Accent, 145), 1.3f);
	G.DrawPath(&Outer, &Path);
	Pen Laser(WithAlpha(Accent, 255), 2.2f);
	G.DrawLine(&Laser, Area.X + Cut, Area.Y, Area.X + Cut + 48.0f, Area.Y);
	G.DrawLine(&Laser, Area.X, Area.Y + Cut, Area.X + Cut, Area.Y);
	G.DrawLine(&Laser, Area.GetRight() - Cut - 48.0f, Area.GetBottom(), Area.GetRight() - Cut, Area.GetBottom());
	G.DrawLine(&Laser, Area.GetRight(), Area.GetBottom() - Cut, Area.GetRight() - Cut, Area.GetBottom());
	Pen Tick(WithAlpha(Accent, 160), 1.4f);
	G.DrawLine(&Tick, Area.GetRight() - Cut - 24.0f, Area.Y, Area.GetRight() - Cut, Area.Y);
	G.DrawLine(&Tick, Area.X + Cut, Area.GetBottom(), Area.X + Cut + 24.0f, Area.GetBottom());
}

class HitItem
{
public:
	RectF Area;
	int Id;
	int Arg;
	HitItem()
	{
		Id = IdNone;
		Arg = 0;
	}
};

class CyberGuardApp
{
public:
	CyberGuard System;
	HWND Window;
	Bitmap* BackBuffer;
	int BufferWidth;
	int BufferHeight;
	float Scale;
	FontFamily* Family;
	Font* HeroFont;
	Font* TitleFont;
	Font* HeadingFont;
	Font* BoldFont;
	Font* SmallFont;
	Font* TinyFont;
	Font* BigFont;
	StringFormat* NearFormat;
	StringFormat* CenterFormat;
	StringFormat* FarFormat;
	StringFormat* WrapFormat;
	Alert Shown[12];
	Alert Current;
	int ShownCount;
	int BlockedShown;
	int BlockedTotal;
	int SelectedBucket;
	bool HasCurrent;
	string BlockedNames[12];
	string SelectedSource;
	string SelectedTarget;
	HitItem Hits[360];
	int HitCount;
	int HoverId;
	int HoverArg;
	int PressId;
	int PressArg;
	float NodeX[50];
	float NodeY[50];
	bool LiveMode;
	bool AutoPilot;
	bool BootDone;
	bool MouseIn;
	int LiveTicks;
	int AutoPilotTicks;
	int ActiveView;
	int ThemeIndex;
	DWORD StartTick;
	DWORD ToastUntil;
	DWORD ViewTick;
	float DisplayThreat;
	float MouseDX;
	float MouseDY;
	float SmoothF[8];
	wstring ToastTitle;
	wstring ToastMsg;
	Color ToastColor;
	CyberGuardApp()
	{
		Window = NULL;
		BackBuffer = nullptr;
		BufferWidth = 0;
		BufferHeight = 0;
		Scale = 1.0f;
		Family = nullptr;
		HeroFont = nullptr;
		TitleFont = nullptr;
		HeadingFont = nullptr;
		BoldFont = nullptr;
		SmallFont = nullptr;
		TinyFont = nullptr;
		BigFont = nullptr;
		NearFormat = nullptr;
		CenterFormat = nullptr;
		FarFormat = nullptr;
		WrapFormat = nullptr;
		ShownCount = 0;
		BlockedShown = 0;
		BlockedTotal = 0;
		SelectedBucket = -1;
		HasCurrent = false;
		SelectedSource = "";
		SelectedTarget = "";
		HitCount = 0;
		HoverId = IdNone;
		HoverArg = 0;
		PressId = IdNone;
		PressArg = 0;
		LiveMode = false;
		AutoPilot = false;
		BootDone = false;
		MouseIn = false;
		LiveTicks = 0;
		AutoPilotTicks = 0;
		ActiveView = ViewCommand;
		ThemeIndex = 0;
		StartTick = GetTickCount();
		ToastUntil = 0;
		ViewTick = 0;
		DisplayThreat = 0.0f;
		MouseDX = 680.0f;
		MouseDY = 400.0f;
		ToastColor = Color(255, 0, 240, 255);
		for (int i = 0; i < 8; i++)
		{
			SmoothF[i] = 0.0f;
		}
		for (int i = 0; i < 50; i++)
		{
			NodeX[i] = 0.0f;
			NodeY[i] = 0.0f;
		}
	}
	Color Primary()
	{
		if (ThemeIndex == 1)
		{
			return Color(255, 255, 45, 95);
		}
		else if (ThemeIndex == 2)
		{
			return Color(255, 255, 200, 40);
		}
		else if (ThemeIndex == 3)
		{
			return Color(255, 42, 255, 165);
		}
		else if (ThemeIndex == 4)
		{
			return Color(255, 255, 238, 0);
		}
		return Color(255, 0, 240, 255);
	}
	Color Secondary()
	{
		if (ThemeIndex == 1)
		{
			return Color(255, 255, 150, 35);
		}
		else if (ThemeIndex == 2)
		{
			return Color(255, 0, 215, 255);
		}
		else if (ThemeIndex == 3)
		{
			return Color(255, 0, 200, 255);
		}
		else if (ThemeIndex == 4)
		{
			return Color(255, 255, 0, 145);
		}
		return Color(255, 185, 85, 255);
	}
	Color Danger()
	{
		if (ThemeIndex == 4)
		{
			return Color(255, 255, 0, 145);
		}
		return Color(255, 255, 35, 90);
	}
	wstring ThemeLabel()
	{
		if (ThemeIndex == 1)
		{
			return L"CRIMSON";
		}
		else if (ThemeIndex == 2)
		{
			return L"GOLD";
		}
		else if (ThemeIndex == 3)
		{
			return L"MATRIX";
		}
		else if (ThemeIndex == 4)
		{
			return L"NEON";
		}
		return L"CYBER";
	}
	float Pulse()
	{
		float CurrentPhase = (float)(GetTickCount() % 1800) / 1800.0f;
		return 0.5f + 0.5f * sinf(CurrentPhase * 6.2831853f);
	}
	float Phase(int Milliseconds)
	{
		return (float)(GetTickCount() % Milliseconds) / (float)Milliseconds;
	}
	bool IsExternal(string Name)
	{
		return Name.length() > 0 && Name[0] >= '0' && Name[0] <= '9';
	}
	int Smooth(int Slot, int Target)
	{
		SmoothF[Slot] = SmoothF[Slot] + ((float)Target - SmoothF[Slot]) * 0.16f;
		if (fabsf((float)Target - SmoothF[Slot]) < 0.5f)
		{
			SmoothF[Slot] = (float)Target;
		}
		return (int)(SmoothF[Slot] + 0.5f);
	}
	void AddHit(RectF Area, int Id, int Arg)
	{
		if (HitCount < 360)
		{
			Hits[HitCount].Area = Area;
			Hits[HitCount].Id = Id;
			Hits[HitCount].Arg = Arg;
			HitCount++;
		}
	}
	bool FindHit(float X, float Y, int& Id, int& Arg)
	{
		for (int i = HitCount - 1; i >= 0; i--)
		{
			if (Hits[i].Area.Contains(X, Y))
			{
				Id = Hits[i].Id;
				Arg = Hits[i].Arg;
				return true;
			}
		}
		Id = IdNone;
		Arg = 0;
		return false;
	}
	void PutText(Graphics& G, wstring Content, Font* TextFont, Color TextColor, RectF Area, StringFormat* Format)
	{
		SolidBrush TextBrush(TextColor);
		G.DrawString(Content.c_str(), -1, TextFont, Area, Format, &TextBrush);
	}
	void ShowToast(wstring Title, wstring Message, Color Tint)
	{
		ToastTitle = Title;
		ToastMsg = Message;
		ToastColor = Tint;
		ToastUntil = GetTickCount() + 3400;
	}
	int ThreatScore()
	{
		int Score = 0;
		if (ShownCount > 0)
		{
			Score = (Shown[0].Priority * 60) / 140;
		}
		Score = Score + System.Alerts.Count * 3 + BlockedTotal * 6;
		if (Score > 100)
		{
			Score = 100;
		}
		if (Score < 0)
		{
			Score = 0;
		}
		return Score;
	}
	void Refresh()
	{
		System.ApplyAging();
		ShownCount = System.GetTopAlerts(Shown, 12);
		BlockedTotal = System.Profiles.CollectBlocked(BlockedNames, 12);
		BlockedShown = BlockedTotal;
		if (BlockedShown > 12)
		{
			BlockedShown = 12;
		}
	}
	void RunAutoPilotStep()
	{
		if (HasCurrent)
		{
			int Decision = DecisionDismiss;
			if (Current.Priority >= 95)
			{
				Decision = DecisionBlock;
			}
			else if (Current.Priority >= 70)
			{
				Decision = DecisionEscalate;
			}
			int AlertId = Current.Id;
			if (System.Resolve(Current, Decision))
			{
				HasCurrent = false;
				ShowToast(L"AI AUTOPILOT", L"Neutralized Alert #" + to_wstring(AlertId) + L" (" + Widen(DecisionName(Decision)) + L")", Color(255, 42, 255, 165));
			}
			Refresh();
		}
		else if (System.TakeNextAlert(Current))
		{
			HasCurrent = true;
			Refresh();
		}
		else
		{
			AutoPilot = false;
			ShowToast(L"AI AUTOPILOT", L"Sector Clear! All threats neutralized.", Color(255, 42, 255, 165));
		}
	}
	void AutoTraceAttack()
	{
		Graph& Net = System.Network;
		if (Net.NodeCount < 2)
		{
			ShowToast(L"NET GRAPH", L"Press DEMO (D) first to populate targets.", Primary());
			return;
		}
		int BestSource = 0;
		int BestRisk = -1;
		for (int i = 0; i < Net.NodeCount; i++)
		{
			if (IsExternal(Net.Names[i]))
			{
				IPProfile* Profile = System.Profiles.Find(Net.Names[i]);
				int Risk = 0;
				if (Profile != nullptr)
				{
					Risk = Profile->RiskScore;
				}
				if (Risk > BestRisk)
				{
					BestRisk = Risk;
					BestSource = i;
				}
			}
		}
		string Targets[3] = { "FileServer", "DBServer", "AuthServer" };
		int Path[50];
		for (int i = 0; i < 3; i++)
		{
			int TargetIndex = Net.FindNode(Targets[i]);
			if (TargetIndex != -1 && Net.ShortestPath(BestSource, TargetIndex, Path) > 0)
			{
				SelectedSource = Net.Names[BestSource];
				SelectedTarget = Net.Names[TargetIndex];
				ShowToast(L"BFS TARGET LOCK", Widen(SelectedSource + " -> " + SelectedTarget), Danger());
				return;
			}
		}
		SelectedSource = Net.Names[BestSource];
		SelectedTarget = "";
		ShowToast(L"BFS RADAR", L"No path to a critical server found.", Primary());
	}
	void OnClick(int Id, int Arg)
	{
		if (!BootDone)
		{
			BootDone = true;
			return;
		}
		if (Id == HitView)
		{
			if (Arg >= 0 && Arg < ViewCount)
			{
				if (Arg != ActiveView)
				{
					ViewTick = GetTickCount();
				}
				ActiveView = Arg;
			}
			return;
		}
		else if (Id == HitAlertRow)
		{
			if (ActiveView != ViewThreats)
			{
				ViewTick = GetTickCount();
				ActiveView = ViewThreats;
			}
			if (!HasCurrent && System.TakeNextAlert(Current))
			{
				HasCurrent = true;
			}
			Refresh();
			return;
		}
		else if (Id == ButtonTheme)
		{
			ThemeIndex = (ThemeIndex + 1) % 5;
			ShowToast(L"CYBERGUARD THEME", L"Active Theme: " + ThemeLabel(), Primary());
			return;
		}
		else if (Id == ButtonAutoPilot)
		{
			AutoPilot = !AutoPilot;
			AutoPilotTicks = 0;
			if (AutoPilot)
			{
				ShowToast(L"AI AUTOPILOT", L"Autonomous Defense ENGAGED", Color(255, 42, 255, 165));
			}
			else
			{
				ShowToast(L"AI AUTOPILOT", L"Manual Control Restored", Color(255, 42, 255, 165));
			}
			return;
		}
		else if (Id == ButtonAutoTrace)
		{
			AutoTraceAttack();
			return;
		}
		else if (Id == HitBucket)
		{
			if (SelectedBucket == Arg)
			{
				SelectedBucket = -1;
			}
			else
			{
				SelectedBucket = Arg;
			}
			return;
		}
		else if (Id == ButtonClearPath)
		{
			SelectedSource = "";
			SelectedTarget = "";
			return;
		}
		else if (Id == ButtonToggleBlockNode && SelectedSource != "")
		{
			IPProfile* Profile = System.Profiles.GetOrCreate(SelectedSource);
			if (Profile->Blocked)
			{
				System.Unblock(SelectedSource);
			}
			else
			{
				Profile->Blocked = true;
				System.Log.Add(SelectedSource + " quarantined");
				ShowToast(L"QUARANTINE", Widen(SelectedSource) + L" isolated", Danger());
			}
		}
		else if (Id == ButtonNormal)
		{
			System.GenerateTraffic(20);
		}
		else if (Id == ButtonDemo)
		{
			if (System.RunDemo())
			{
				ShowToast(L"FULL DEMO EXECUTED", L"Multi-stage attack simulated on all 5 structures", Danger());
			}
			else
			{
				ShowToast(L"EVENT QUEUE FULL", L"Press PROCESS first, then run the demo.", Danger());
			}
		}
		else if (Id == ButtonBrute)
		{
			System.InjectAttack(1);
		}
		else if (Id == ButtonScan)
		{
			System.InjectAttack(2);
		}
		else if (Id == ButtonExfil)
		{
			System.InjectAttack(3);
		}
		else if (Id == ButtonBlacklist)
		{
			System.InjectAttack(4);
		}
		else if (Id == ButtonOffHours)
		{
			System.InjectAttack(5);
		}
		else if (Id == ButtonLateral)
		{
			System.InjectAttack(6);
		}
		else if (Id == ButtonProcess)
		{
			System.ProcessEvents();
		}
		else if (Id == ButtonReview)
		{
			if (!HasCurrent && System.TakeNextAlert(Current))
			{
				HasCurrent = true;
			}
		}
		else if (Id == ButtonUndo)
		{
			System.UndoLast();
		}
		else if ((Id == ButtonDismiss || Id == ButtonEscalate || Id == ButtonBlock) && HasCurrent)
		{
			int Decision = DecisionDismiss;
			if (Id == ButtonEscalate)
			{
				Decision = DecisionEscalate;
			}
			else if (Id == ButtonBlock)
			{
				Decision = DecisionBlock;
			}
			if (System.Resolve(Current, Decision))
			{
				HasCurrent = false;
			}
		}
		else if (Id == ButtonDefer && HasCurrent)
		{
			if (System.Defer(Current))
			{
				HasCurrent = false;
			}
		}
		else if (Id == ButtonLive)
		{
			LiveMode = !LiveMode;
			LiveTicks = 0;
			if (LiveMode)
			{
				ShowToast(L"LIVE FEED", L"Live traffic stream ENGAGED", Primary());
			}
			else
			{
				ShowToast(L"LIVE FEED", L"Live stream paused", Primary());
			}
		}
		else if (Id == ButtonExport)
		{
			if (System.ExportReport("cyberguard_report.txt"))
			{
				ShowToast(L"REPORT EXPORTED", L"Saved full audit to cyberguard_report.txt", Color(255, 42, 255, 165));
			}
			else
			{
				ShowToast(L"EXPORT FAILED", L"Could not write cyberguard_report.txt", Danger());
			}
		}
		else if (Id == ButtonReset)
		{
			System.Reset();
			HasCurrent = false;
			LiveMode = false;
			AutoPilot = false;
			SelectedSource = "";
			SelectedTarget = "";
			SelectedBucket = -1;
			ShowToast(L"SYSTEM RESET", L"All data structures cleared.", Primary());
		}
		else if (Id == HitUnblock && Arg >= 0 && Arg < BlockedShown)
		{
			System.Unblock(BlockedNames[Arg]);
		}
		else if (Id == HitNode && Arg >= 0 && Arg < System.Network.NodeCount)
		{
			string Name = System.Network.Names[Arg];
			if (SelectedSource == "" || SelectedTarget != "")
			{
				SelectedSource = Name;
				SelectedTarget = "";
			}
			else if (Name != SelectedSource)
			{
				SelectedTarget = Name;
			}
			return;
		}
		Refresh();
	}
	void HudButton(Graphics& G, RectF Area, wstring Label, int Id, int Arg, Color Accent, bool Enabled, wstring Badge)
	{
		bool Hover = Enabled && HoverId == Id && HoverArg == Arg;
		bool Down = Hover && PressId == Id && PressArg == Arg;
		RectF Box = Area;
		if (Down)
		{
			Box.Y = Box.Y + 1.5f;
		}
		GraphicsPath Path;
		ChamferPath(Path, Box, 7.0f);
		int Alpha = 58;
		if (!Enabled)
		{
			Alpha = 18;
		}
		else if (Down)
		{
			Alpha = 165;
		}
		else if (Hover)
		{
			Alpha = 128;
		}
		LinearGradientBrush Fill(Box, WithAlpha(Accent, Alpha + 24), WithAlpha(Accent, Alpha), LinearGradientModeVertical);
		G.FillPath(&Fill, &Path);
		if (Hover)
		{
			Pen Glow(WithAlpha(Accent, 105), 4.4f);
			G.DrawPath(&Glow, &Path);
		}
		int BorderAlpha = 55;
		if (Enabled)
		{
			if (Hover)
			{
				BorderAlpha = 255;
			}
			else
			{
				BorderAlpha = 195;
			}
		}
		float BorderWidth = 1.2f;
		if (Hover)
		{
			BorderWidth = 1.7f;
		}
		Pen Border(WithAlpha(Accent, BorderAlpha), BorderWidth);
		G.DrawPath(&Border, &Path);
		int TextAlpha = 100;
		if (Enabled)
		{
			TextAlpha = 255;
		}
		PutText(G, Label, BoldFont, Color((BYTE)TextAlpha, 245, 250, 255), Box, CenterFormat);
		if (Badge != L"")
		{
			RectF BadgeArea(Box.GetRight() - 28.0f, Box.Y + 4.0f, 22.0f, Box.Height - 8.0f);
			SolidBrush BadgeBrush(Accent);
			G.FillRectangle(&BadgeBrush, BadgeArea);
			PutText(G, Badge, TinyFont, Color(255, 5, 8, 14), BadgeArea, CenterFormat);
		}
		if (Enabled)
		{
			AddHit(Area, Id, Arg);
		}
	}
	void DrawPanelHeader(Graphics& G, RectF Area, wstring Title, Color Accent)
	{
		SolidBrush Tag(Accent);
		G.FillRectangle(&Tag, Area.X + 14.0f, Area.Y + 12.0f, 8.0f, 16.0f);
		PutText(G, Title, HeadingFont, Color(255, 248, 252, 255), RectF(Area.X + 30.0f, Area.Y + 9.0f, Area.Width - 44.0f, 22.0f), NearFormat);
		Pen Line(WithAlpha(Accent, 78), 1.0f);
		G.DrawLine(&Line, Area.X + 14.0f, Area.Y + 36.0f, Area.GetRight() - 14.0f, Area.Y + 36.0f);
	}
	void EdgeGlow(Graphics& G, float Width, float Height, Color Tint, int AlphaMax, float Size)
	{
		Color Solid = WithAlpha(Tint, AlphaMax);
		Color Clear = WithAlpha(Tint, 0);
		LinearGradientBrush LeftBrush(RectF(0.0f, 0.0f, Size, Height), Solid, Clear, LinearGradientModeHorizontal);
		G.FillRectangle(&LeftBrush, 0.0f, 0.0f, Size, Height);
		LinearGradientBrush RightBrush(RectF(Width - Size, 0.0f, Size, Height), Clear, Solid, LinearGradientModeHorizontal);
		G.FillRectangle(&RightBrush, Width - Size, 0.0f, Size, Height);
		LinearGradientBrush TopBrush(RectF(0.0f, 0.0f, Width, Size), Solid, Clear, LinearGradientModeVertical);
		G.FillRectangle(&TopBrush, 0.0f, 0.0f, Width, Size);
		LinearGradientBrush BottomBrush(RectF(0.0f, Height - Size, Width, Size), Clear, Solid, LinearGradientModeVertical);
		G.FillRectangle(&BottomBrush, 0.0f, Height - Size, Width, Size);
	}
	void DrawStars(Graphics& G, float Width, float Height)
	{
		float OffsetX = (MouseDX - Width * 0.5f) * 0.02f;
		float OffsetY = (MouseDY - Height * 0.5f) * 0.02f;
		SolidBrush StarBrush(Color(255, 255, 255, 255));
		for (int i = 0; i < 110; i++)
		{
			float Layer = 0.25f + Hash01(i * 3 + 2) * 1.0f;
			float X = fmodf(Hash01(i * 3) * Width - OffsetX * Layer + Width * 2.0f, Width);
			float Y = fmodf(Hash01(i * 3 + 1) * Height - OffsetY * Layer + Height * 2.0f, Height);
			float Twinkle = 0.5f + 0.5f * sinf(Phase(2400 + (i % 7) * 450) * 6.2831853f + (float)i);
			Color StarTint = Color(255, 220, 240, 255);
			if (i % 5 == 0)
			{
				StarTint = Secondary();
			}
			StarBrush.SetColor(WithAlpha(StarTint, (int)(40.0f + 150.0f * Twinkle * Layer)));
			float Size = 0.8f + Layer * 1.3f;
			G.FillEllipse(&StarBrush, X, Y, Size, Size);
		}
	}
	void DrawBackground(Graphics& G, float Width, float Height)
	{
		Color Color1 = Color(255, 5, 6, 18);
		Color Color2 = Color(255, 16, 8, 34);
		Color Color3 = Color(255, 4, 14, 28);
		if (ThemeIndex == 1)
		{
			Color1 = Color(255, 12, 5, 8);
			Color2 = Color(255, 30, 10, 12);
			Color3 = Color(255, 12, 8, 10);
		}
		else if (ThemeIndex == 2)
		{
			Color1 = Color(255, 8, 10, 22);
			Color2 = Color(255, 22, 16, 26);
			Color3 = Color(255, 6, 14, 24);
		}
		else if (ThemeIndex == 3)
		{
			Color1 = Color(255, 2, 12, 10);
			Color2 = Color(255, 5, 24, 20);
			Color3 = Color(255, 3, 14, 20);
		}
		else if (ThemeIndex == 4)
		{
			Color1 = Color(255, 14, 4, 22);
			Color2 = Color(255, 30, 6, 38);
			Color3 = Color(255, 8, 12, 26);
		}
		LinearGradientBrush Fill(PointF(0.0f, 0.0f), PointF(Width, Height), Color1, Color3);
		Color Shades[3] = { Color1, Color2, Color3 };
		REAL Positions[3] = { 0.0f, 0.5f, 1.0f };
		Fill.SetInterpolationColors(Shades, Positions, 3);
		G.FillRectangle(&Fill, 0.0f, 0.0f, Width, Height);
		DrawStars(G, Width, Height);
		float Angle = Phase(30000) * 6.2831853f;
		Blob(G, Width * 0.16f + sinf(Angle) * 50.0f, Height * 0.22f + cosf(Angle) * 30.0f, 440.0f, Secondary(), 95);
		Blob(G, Width * 0.84f + cosf(Angle) * 45.0f, Height * 0.78f + sinf(Angle) * 30.0f, 460.0f, Primary(), 95);
		float HorizonY = Height * 0.52f;
		float VanishX = Width * 0.5f;
		RectF HorizonArea(0.0f, HorizonY - 70.0f, Width, 70.0f);
		LinearGradientBrush HorizonFill(HorizonArea, WithAlpha(Primary(), 0), WithAlpha(Primary(), 46), LinearGradientModeVertical);
		G.FillRectangle(&HorizonFill, HorizonArea);
		Pen HorizonPen(WithAlpha(Primary(), 90), 1.4f);
		G.DrawLine(&HorizonPen, 0.0f, HorizonY, Width, HorizonY);
		Pen PerspectivePen(WithAlpha(Primary(), 30), 1.0f);
		for (int i = -10; i <= 10; i++)
		{
			G.DrawLine(&PerspectivePen, VanishX + (float)i * 22.0f, HorizonY, VanishX + (float)i * 195.0f, Height);
		}
		float Scroll = Phase(2200);
		for (int j = 0; j < 10; j++)
		{
			float Z = ((float)j + Scroll) / 10.0f;
			float Y = HorizonY + (Height - HorizonY) * (Z * Z);
			Pen GridLine(WithAlpha(Primary(), (int)(Z * 42.0f)), 1.0f);
			G.DrawLine(&GridLine, 0.0f, Y, Width, Y);
		}
		EdgeGlow(G, Width, Height, Color(255, 0, 0, 0), 150, 150.0f);
	}
	void Project(float Latitude, float Longitude, float Radius, float CenterX, float CenterY, float& ScreenX, float& ScreenY, float& DepthZ)
	{
		float CosTilt = cosf(0.36f);
		float SinTilt = sinf(0.36f);
		float X3 = Radius * cosf(Latitude) * cosf(Longitude);
		float Y3 = Radius * sinf(Latitude);
		float Z3 = Radius * cosf(Latitude) * sinf(Longitude);
		float YProjected = Y3 * CosTilt - Z3 * SinTilt;
		DepthZ = Y3 * SinTilt + Z3 * CosTilt;
		ScreenX = CenterX + X3;
		ScreenY = CenterY + YProjected;
	}
	void Draw3DGlobe(Graphics& G, RectF Area)
	{
		Color CoreColor = Primary();
		if (DisplayThreat >= 65.0f)
		{
			CoreColor = Danger();
		}
		HudPanel(G, Area, CoreColor, 16.0f);
		DrawPanelHeader(G, Area, L"GLOBAL THREAT MONITOR // 3D NETWORK CORE", CoreColor);
		PutText(G, L"SIM " + Widen(FormatTime(System.Sim.Clock)), TinyFont, WithAlpha(CoreColor, 220), RectF(Area.GetRight() - 170.0f, Area.Y + 9.0f, 154.0f, 22.0f), FarFormat);
		float CenterX = Area.X + Area.Width * 0.5f;
		float CenterY = Area.Y + Area.Height * 0.53f;
		float Radius = SmallerOf(Area.Width, Area.Height) * 0.35f;
		float Rotation = Phase(12000) * 6.2831853f;
		float Beat = Pulse();
		Blob(G, CenterX, CenterY, Radius * 1.55f, CoreColor, 55);
		GraphicsPath Body;
		Body.AddEllipse(CenterX - Radius, CenterY - Radius, Radius * 2.0f, Radius * 2.0f);
		PathGradientBrush BodyBrush(&Body);
		BodyBrush.SetCenterPoint(PointF(CenterX - Radius * 0.35f, CenterY - Radius * 0.4f));
		BodyBrush.SetCenterColor(WithAlpha(CoreColor, 85));
		Color Surround = Color(228, 3, 6, 16);
		int SurroundCount = 1;
		BodyBrush.SetSurroundColors(&Surround, &SurroundCount);
		G.FillPath(&BodyBrush, &Body);
		Pen Rim(WithAlpha(CoreColor, 135), 5.0f);
		G.DrawEllipse(&Rim, CenterX - Radius, CenterY - Radius, Radius * 2.0f, Radius * 2.0f);
		Pen RimHighlight(WithAlpha(Color(255, 255, 255, 255), 165), 1.2f);
		G.DrawEllipse(&RimHighlight, CenterX - Radius, CenterY - Radius, Radius * 2.0f, Radius * 2.0f);
		Pen RingPen(WithAlpha(Primary(), 55), 1.2f);
		G.DrawEllipse(&RingPen, CenterX - Radius * 1.18f, CenterY - Radius * 1.18f, Radius * 2.36f, Radius * 2.36f);
		float Spin = Phase(6000) * 360.0f;
		Pen ArcPen(WithAlpha(Secondary(), 190), 2.2f);
		G.DrawArc(&ArcPen, CenterX - Radius * 1.18f, CenterY - Radius * 1.18f, Radius * 2.36f, Radius * 2.36f, Spin, 60.0f);
		G.DrawArc(&ArcPen, CenterX - Radius * 1.18f, CenterY - Radius * 1.18f, Radius * 2.36f, Radius * 2.36f, Spin + 180.0f, 60.0f);
		SolidBrush DotBrush(Color(255, 255, 255, 255));
		for (int i = -70; i <= 70; i = i + 7)
		{
			for (int j = 0; j < 360; j = j + 7)
			{
				float Latitude = (float)i * 3.14159265f / 180.0f;
				float Longitude = (float)j * 3.14159265f / 180.0f;
				float Noise = sinf(Latitude * 2.1f + 1.3f) * cosf(Longitude * 1.7f) + 0.6f * sinf(Longitude * 3.1f + Latitude * 1.2f) + 0.4f * cosf(Latitude * 4.3f - Longitude * 2.2f);
				if (Noise < 0.55f)
				{
					continue;
				}
				float ScreenX;
				float ScreenY;
				float DepthZ;
				Project(Latitude, Longitude + Rotation, Radius, CenterX, CenterY, ScreenX, ScreenY, DepthZ);
				if (DepthZ <= 0.0f)
				{
					continue;
				}
				DotBrush.SetColor(WithAlpha(Primary(), 50 + (int)(170.0f * DepthZ / Radius)));
				G.FillEllipse(&DotBrush, ScreenX - 1.3f, ScreenY - 1.3f, 2.6f, 2.6f);
			}
		}
		for (int i = -60; i <= 60; i = i + 30)
		{
			float Latitude = (float)i * 3.14159265f / 180.0f;
			float PrevX = 0.0f;
			float PrevY = 0.0f;
			float PrevZ = 0.0f;
			for (int j = 0; j <= 32; j++)
			{
				float Longitude = (float)j * 6.2831853f / 32.0f + Rotation;
				float ScreenX;
				float ScreenY;
				float DepthZ;
				Project(Latitude, Longitude, Radius, CenterX, CenterY, ScreenX, ScreenY, DepthZ);
				if (j > 0)
				{
					int Alpha = 34;
					if (DepthZ >= 0.0f && PrevZ >= 0.0f)
					{
						Alpha = 145;
					}
					float LineWidth = 1.0f;
					if (i == 0 && DepthZ >= 0.0f)
					{
						LineWidth = 1.8f;
					}
					Pen LatPen(WithAlpha(Primary(), Alpha), LineWidth);
					G.DrawLine(&LatPen, PrevX, PrevY, ScreenX, ScreenY);
				}
				PrevX = ScreenX;
				PrevY = ScreenY;
				PrevZ = DepthZ;
			}
		}
		for (int i = 0; i < 8; i++)
		{
			float Longitude = (float)i * 3.14159265f / 4.0f + Rotation;
			float PrevX = 0.0f;
			float PrevY = 0.0f;
			float PrevZ = 0.0f;
			for (int j = 0; j <= 24; j++)
			{
				float Latitude = -1.5707963f + (float)j * 3.14159265f / 24.0f;
				float ScreenX;
				float ScreenY;
				float DepthZ;
				Project(Latitude, Longitude, Radius, CenterX, CenterY, ScreenX, ScreenY, DepthZ);
				if (j > 0)
				{
					int Alpha = 28;
					if (DepthZ >= 0.0f && PrevZ >= 0.0f)
					{
						Alpha = 125;
					}
					Pen LonPen(WithAlpha(Secondary(), Alpha), 1.0f);
					G.DrawLine(&LonPen, PrevX, PrevY, ScreenX, ScreenY);
				}
				PrevX = ScreenX;
				PrevY = ScreenY;
				PrevZ = DepthZ;
			}
		}
		float HqX;
		float HqY;
		float HqZ;
		Project(0.25f, 0.9f + Rotation, Radius, CenterX, CenterY, HqX, HqY, HqZ);
		int Pins = ShownCount;
		if (Pins > 6)
		{
			Pins = 6;
		}
		float PinLats[6] = { 0.4f, -0.3f, 0.7f, -0.55f, 0.15f, -0.1f };
		float PinLons[6] = { 0.5f, 1.8f, 3.1f, 4.4f, 5.2f, 2.5f };
		for (int i = 0; i < Pins; i++)
		{
			float ScreenX;
			float ScreenY;
			float DepthZ;
			Project(PinLats[i], PinLons[i] + Rotation, Radius, CenterX, CenterY, ScreenX, ScreenY, DepthZ);
			if (DepthZ > 0.0f && HqZ > 0.0f)
			{
				Color Tint = TierColor(Shown[i].Priority);
				float MidX = (ScreenX + HqX) * 0.5f;
				float MidY = (ScreenY + HqY) * 0.5f;
				float ControlX = MidX + (MidX - CenterX) * 0.7f;
				float ControlY = MidY + (MidY - CenterY) * 0.7f - Radius * 0.22f;
				PointF Curve[21];
				for (int k = 0; k <= 20; k++)
				{
					float T = (float)k / 20.0f;
					float U = 1.0f - T;
					Curve[k] = PointF(U * U * ScreenX + 2.0f * U * T * ControlX + T * T * HqX, U * U * ScreenY + 2.0f * U * T * ControlY + T * T * HqY);
				}
				Pen CurvePen(WithAlpha(Tint, 155), 1.5f);
				G.DrawLines(&CurvePen, Curve, 21);
				float PacketT = Phase(1700) + (float)i * 0.17f;
				if (PacketT > 1.0f)
				{
					PacketT = PacketT - 1.0f;
				}
				float PacketU = 1.0f - PacketT;
				float PacketX = PacketU * PacketU * ScreenX + 2.0f * PacketU * PacketT * ControlX + PacketT * PacketT * HqX;
				float PacketY = PacketU * PacketU * ScreenY + 2.0f * PacketU * PacketT * ControlY + PacketT * PacketT * HqY;
				GlowDot(G, PacketX, PacketY, 2.6f, Color(255, 255, 255, 255), Beat);
			}
		}
		if (HqZ > -Radius * 0.1f)
		{
			Color HqColor = Color(255, 42, 255, 165);
			float RingPhase = Phase(1500);
			Pen PulseRing(WithAlpha(HqColor, (int)(170.0f * (1.0f - RingPhase))), 1.6f);
			G.DrawEllipse(&PulseRing, HqX - 8.0f - 22.0f * RingPhase, HqY - 8.0f - 22.0f * RingPhase, 16.0f + 44.0f * RingPhase, 16.0f + 44.0f * RingPhase);
			GlowDot(G, HqX, HqY, 6.0f, HqColor, Beat);
			PutText(G, L"HQ CORE", TinyFont, HqColor, RectF(HqX + 12.0f, HqY - 8.0f, 80.0f, 16.0f), NearFormat);
		}
		for (int i = 0; i < Pins; i++)
		{
			float ScreenX;
			float ScreenY;
			float DepthZ;
			Project(PinLats[i], PinLons[i] + Rotation, Radius, CenterX, CenterY, ScreenX, ScreenY, DepthZ);
			if (DepthZ > -Radius * 0.1f)
			{
				Color Tint = TierColor(Shown[i].Priority);
				GlowDot(G, ScreenX, ScreenY, 5.5f, Tint, Beat);
				Pen Cross(WithAlpha(Tint, 195), 1.0f);
				G.DrawLine(&Cross, ScreenX - 12.0f, ScreenY, ScreenX + 12.0f, ScreenY);
				G.DrawLine(&Cross, ScreenX, ScreenY - 12.0f, ScreenX, ScreenY + 12.0f);
				PutText(G, L"#" + to_wstring(Shown[i].Id) + L" " + Widen(Shown[i].Offender), TinyFont, Tint, RectF(ScreenX + 10.0f, ScreenY - 8.0f, 130.0f, 16.0f), NearFormat);
			}
		}
		for (int k = 0; k < 3; k++)
		{
			float OrbitAngle = Phase(9000 + k * 2500) * 6.2831853f + (float)k * 2.1f;
			GlowDot(G, CenterX + cosf(OrbitAngle) * Radius * 1.18f, CenterY + sinf(OrbitAngle) * Radius * 1.18f, 3.0f, Secondary(), Beat);
		}
		int Score = (int)(DisplayThreat + 0.5f);
		PutText(G, L"THREAT LEVEL: " + to_wstring(Score) + L"%", HeadingFont, CoreColor, RectF(Area.X + 16.0f, Area.GetBottom() - 32.0f, 220.0f, 22.0f), NearFormat);
		PutText(G, L"EVENTS: " + to_wstring(Smooth(0, System.EventsProcessed)) + L"  |  ALERTS: " + to_wstring(Smooth(1, System.AlertsRaised)) + L"  |  BLOCKED: " + to_wstring(Smooth(2, BlockedTotal)), TinyFont, Color(215, 236, 250, 255), RectF(Area.GetRight() - 320.0f, Area.GetBottom() - 30.0f, 304.0f, 20.0f), FarFormat);
	}
	void DrawLeftRail(Graphics& G, float Height)
	{
		RectF Rail(12.0f, 12.0f, 92.0f, Height - 24.0f);
		HudPanel(G, Rail, Primary(), 10.0f);
		Color ShieldTint = Primary();
		if (ThreatScore() >= 50)
		{
			ShieldTint = Danger();
		}
		DrawShield(G, Rail.X + 46.0f, Rail.Y + 34.0f, 16.0f, ShieldTint, Pulse());
		PutText(G, L"CYBER", TinyFont, Primary(), RectF(Rail.X, Rail.Y + 56.0f, Rail.Width, 16.0f), CenterFormat);
		wstring Codes[ViewCount] = { L"01", L"02", L"03", L"04", L"05" };
		wstring Names[ViewCount] = { L"COMMAND", L"HEAP OPS", L"NET GRAPH", L"HASH MAP", L"SIM LAB" };
		for (int i = 0; i < ViewCount; i++)
		{
			RectF ButtonArea(Rail.X + 8.0f, Rail.Y + 86.0f + (float)i * 76.0f, Rail.Width - 16.0f, 64.0f);
			bool Active = (ActiveView == i);
			bool Hover = (HoverId == HitView && HoverArg == i);
			GraphicsPath Path;
			ChamferPath(Path, ButtonArea, 8.0f);
			int FillAlpha = 16;
			if (Active)
			{
				FillAlpha = 105;
			}
			else if (Hover)
			{
				FillAlpha = 46;
			}
			SolidBrush FillBrush(WithAlpha(Primary(), FillAlpha));
			G.FillPath(&FillBrush, &Path);
			int BorderAlpha = 75;
			float BorderWidth = 1.0f;
			if (Active)
			{
				BorderAlpha = 255;
				BorderWidth = 1.9f;
			}
			Pen BorderPen(WithAlpha(Primary(), BorderAlpha), BorderWidth);
			G.DrawPath(&BorderPen, &Path);
			if (Active)
			{
				SolidBrush Bar(Primary());
				G.FillRectangle(&Bar, ButtonArea.X - 5.0f, ButtonArea.Y + 9.0f, 3.5f, ButtonArea.Height - 18.0f);
			}
			Color CodeColor = Primary();
			int NameAlpha = 180;
			if (Active)
			{
				CodeColor = Color(255, 255, 255, 255);
				NameAlpha = 255;
			}
			PutText(G, Codes[i], HeadingFont, CodeColor, RectF(ButtonArea.X, ButtonArea.Y + 8.0f, ButtonArea.Width, 24.0f), CenterFormat);
			PutText(G, Names[i], TinyFont, Color((BYTE)NameAlpha, 232, 246, 255), RectF(ButtonArea.X, ButtonArea.Y + 36.0f, ButtonArea.Width, 18.0f), CenterFormat);
			AddHit(ButtonArea, HitView, i);
		}
		float LedY = Rail.GetBottom() - 112.0f;
		Color OffColor = Color(255, 70, 80, 100);
		Color OnColor = Color(255, 42, 255, 165);
		Color AutoColor = OffColor;
		int AutoAlpha = 135;
		if (AutoPilot)
		{
			AutoColor = OnColor;
			AutoAlpha = 255;
		}
		Color LiveColor = OffColor;
		int LiveAlpha = 135;
		if (LiveMode)
		{
			LiveColor = OnColor;
			LiveAlpha = 255;
		}
		SolidBrush LedAuto(AutoColor);
		SolidBrush LedLive(LiveColor);
		G.FillEllipse(&LedAuto, Rail.X + 14.0f, LedY + 4.0f, 8.0f, 8.0f);
		G.FillEllipse(&LedLive, Rail.X + 14.0f, LedY + 24.0f, 8.0f, 8.0f);
		PutText(G, L"AI", TinyFont, Color((BYTE)AutoAlpha, 230, 245, 255), RectF(Rail.X + 28.0f, LedY, 56.0f, 16.0f), NearFormat);
		PutText(G, L"LIVE", TinyFont, Color((BYTE)LiveAlpha, 230, 245, 255), RectF(Rail.X + 28.0f, LedY + 20.0f, 56.0f, 16.0f), NearFormat);
		HudButton(G, RectF(Rail.X + 8.0f, Rail.GetBottom() - 52.0f, Rail.Width - 16.0f, 40.0f), ThemeLabel(), ButtonTheme, 0, Secondary(), true, L"");
	}
	void DrawTopStrip(Graphics& G, float X, float Width)
	{
		RectF Strip(X, 12.0f, Width, 56.0f);
		HudPanel(G, Strip, Primary(), 10.0f);
		PutText(G, L"CYBERGUARD SOC", HeadingFont, Color(255, 255, 255, 255), RectF(Strip.X + 18.0f, Strip.Y + 8.0f, 220.0f, 22.0f), NearFormat);
		PutText(G, L"AI THREAT MONITOR  |  5 DATA STRUCTURES", TinyFont, WithAlpha(Primary(), 220), RectF(Strip.X + 18.0f, Strip.Y + 32.0f, 340.0f, 16.0f), NearFormat);
		int Threat = ThreatScore();
		Color StatusColor = Color(255, 42, 255, 165);
		wstring Defcon = L"DEFCON 5 // SECURE";
		if (Threat >= 75)
		{
			StatusColor = Danger();
			Defcon = L"DEFCON 1 // CRITICAL";
		}
		else if (Threat >= 45)
		{
			StatusColor = Color(255, 255, 130, 15);
			Defcon = L"DEFCON 2 // ELEVATED";
		}
		else if (Threat >= 15)
		{
			StatusColor = Color(255, 255, 220, 20);
			Defcon = L"DEFCON 3 // GUARDED";
		}
		RectF StatusBox(Strip.X + 365.0f, Strip.Y + 14.0f, 190.0f, 28.0f);
		GraphicsPath StatusPath;
		ChamferPath(StatusPath, StatusBox, 6.0f);
		SolidBrush StatusFill(WithAlpha(StatusColor, 45 + (int)(30.0f * Pulse())));
		G.FillPath(&StatusFill, &StatusPath);
		Pen StatusBorder(WithAlpha(StatusColor, 220), 1.25f);
		G.DrawPath(&StatusBorder, &StatusPath);
		PutText(G, Defcon, TinyFont, StatusColor, StatusBox, CenterFormat);
		float BarX = Strip.X + 572.0f;
		PutText(G, L"THREAT " + to_wstring((int)(DisplayThreat + 0.5f)) + L"%  |  PENDING: " + to_wstring(System.Alerts.Count), TinyFont, StatusColor, RectF(BarX, Strip.Y + 9.0f, 185.0f, 16.0f), NearFormat);
		RectF Bar(BarX, Strip.Y + 30.0f, 165.0f, 9.0f);
		SolidBrush BarBackground(Color(42, 255, 255, 255));
		G.FillRectangle(&BarBackground, Bar);
		float FillWidth = Bar.Width * SmallerOf(DisplayThreat, 100.0f) / 100.0f;
		if (FillWidth > 2.0f)
		{
			RectF FillRect(Bar.X, Bar.Y, FillWidth, Bar.Height);
			LinearGradientBrush BarFill(FillRect, Color(255, 42, 255, 165), StatusColor, LinearGradientModeHorizontal);
			G.FillRectangle(&BarFill, FillRect);
		}
		Pen BarBorder(WithAlpha(StatusColor, 160), 1.0f);
		G.DrawRectangle(&BarBorder, Bar);
		float RightX = Strip.GetRight() - 12.0f;
		float ButtonY = Strip.Y + 11.0f;
		float ButtonHeight = 34.0f;
		wstring AutoLabel = L"AI AUTO";
		Color AutoTint = Danger();
		if (AutoPilot)
		{
			AutoLabel = L"AI: ON";
			AutoTint = Color(255, 42, 255, 165);
		}
		HudButton(G, RectF(RightX - 86.0f, ButtonY, 86.0f, ButtonHeight), AutoLabel, ButtonAutoPilot, 0, AutoTint, true, L"");
		RightX = RightX - 92.0f;
		wstring LiveLabel = L"LIVE";
		Color LiveTint = Primary();
		if (LiveMode)
		{
			LiveLabel = L"LIVE ON";
			LiveTint = Color(255, 42, 255, 165);
		}
		HudButton(G, RectF(RightX - 74.0f, ButtonY, 74.0f, ButtonHeight), LiveLabel, ButtonLive, 0, LiveTint, true, L"");
		RightX = RightX - 80.0f;
		HudButton(G, RectF(RightX - 64.0f, ButtonY, 64.0f, ButtonHeight), L"UNDO", ButtonUndo, 0, Color(255, 255, 200, 40), System.Undo.Size() > 0, L"");
		RightX = RightX - 70.0f;
		int Waiting = System.Incoming.Size();
		wstring ProcessLabel = L"PROCESS";
		wstring ProcessBadge = L"";
		if (Waiting > 0)
		{
			ProcessLabel = L"PROC";
			ProcessBadge = to_wstring(Waiting);
		}
		HudButton(G, RectF(RightX - 92.0f, ButtonY, 92.0f, ButtonHeight), ProcessLabel, ButtonProcess, 0, Primary(), Waiting > 0, ProcessBadge);
		RightX = RightX - 98.0f;
		HudButton(G, RectF(RightX - 72.0f, ButtonY, 72.0f, ButtonHeight), L"DEMO", ButtonDemo, 0, Danger(), true, L"");
	}
	void DrawWarRoom(Graphics& G, float X, float Y, float Width, float Height)
	{
		float Gap = 12.0f;
		float LeftWidth = 285.0f;
		float RightWidth = 355.0f;
		float MiddleWidth = Width - LeftWidth - RightWidth - 2.0f * Gap;
		RectF DsPanel(X, Y, LeftWidth, Height);
		HudPanel(G, DsPanel, Primary(), 12.0f);
		DrawPanelHeader(G, DsPanel, L"DATA STRUCTURE CORES", Primary());
		wstring Names[5] = { L"QUEUE (FIFO)", L"MAX-HEAP", L"STACK (LIFO)", L"HASH TABLE", L"ATTACK GRAPH" };
		int Values[5] = { System.Incoming.Size(), System.Alerts.Count, System.Undo.Size(), System.Profiles.Count, System.Network.NodeCount };
		int Capacities[5] = { 500, 200, 200, 53, 50 };
		wstring Complexities[5] = { L"O(1) Circular Buffer", L"O(log n) Priority Tree", L"O(1) Undo Tower", L"O(1) 53-Bucket Chain", L"O(V+E) BFS Pathing" };
		int Targets[5] = { ViewSimLogs, ViewThreats, ViewThreats, ViewIntel, ViewRadar };
		Color Colors[5] = { Primary(), Danger(), Color(255, 255, 200, 40), Color(255, 42, 255, 165), Secondary() };
		float RowHeight = (Height - 58.0f) / 5.0f;
		for (int i = 0; i < 5; i++)
		{
			RectF Row(X + 14.0f, Y + 48.0f + (float)i * RowHeight, LeftWidth - 28.0f, RowHeight - 10.0f);
			bool Hover = (HoverId == HitView && HoverArg == Targets[i]);
			GraphicsPath Path;
			ChamferPath(Path, Row, 8.0f);
			int FillAlpha = 24;
			int BorderAlpha = 120;
			float BorderWidth = 1.0f;
			if (Hover)
			{
				FillAlpha = 58;
				BorderAlpha = 255;
				BorderWidth = 1.7f;
			}
			SolidBrush FillBrush(WithAlpha(Colors[i], FillAlpha));
			G.FillPath(&FillBrush, &Path);
			Pen BorderPen(WithAlpha(Colors[i], BorderAlpha), BorderWidth);
			G.DrawPath(&BorderPen, &Path);
			float MidY = Row.Y + Row.Height * 0.5f;
			PutText(G, to_wstring(Values[i]), BigFont, Color(255, 255, 255, 255), RectF(Row.X + 10.0f, Row.Y, 64.0f, Row.Height), NearFormat);
			PutText(G, Names[i], BoldFont, Colors[i], RectF(Row.X + 76.0f, MidY - 32.0f, Row.Width - 86.0f, 20.0f), NearFormat);
			PutText(G, Complexities[i], TinyFont, Color(190, 220, 240, 255), RectF(Row.X + 76.0f, MidY - 11.0f, Row.Width - 86.0f, 16.0f), NearFormat);
			RectF BarArea(Row.X + 76.0f, MidY + 12.0f, Row.Width - 90.0f, 6.0f);
			SolidBrush BarBackground(Color(42, 255, 255, 255));
			G.FillRectangle(&BarBackground, BarArea);
			float Fraction = (float)Values[i] / (float)Capacities[i];
			if (Fraction > 1.0f)
			{
				Fraction = 1.0f;
			}
			if (Fraction > 0.0f)
			{
				SolidBrush BarFill(WithAlpha(Colors[i], 235));
				G.FillRectangle(&BarFill, BarArea.X, BarArea.Y, SmallerOf(BarArea.Width, LargerOf(3.0f, BarArea.Width * Fraction)), BarArea.Height);
			}
			wstring CapacityText = to_wstring(Values[i]) + L" / " + to_wstring(Capacities[i]);
			if (i == 3)
			{
				CapacityText = L"load factor " + Fixed2(System.Profiles.LoadFactor());
			}
			PutText(G, CapacityText, TinyFont, Color(155, 205, 230, 250), RectF(Row.X + 76.0f, MidY + 20.0f, Row.Width - 86.0f, 16.0f), NearFormat);
			AddHit(Row, HitView, Targets[i]);
		}
		Draw3DGlobe(G, RectF(X + LeftWidth + Gap, Y, MiddleWidth, Height));
		float FeedHeight = Height * 0.56f;
		RectF Feed(X + LeftWidth + MiddleWidth + 2.0f * Gap, Y, RightWidth, FeedHeight);
		HudPanel(G, Feed, Danger(), 12.0f);
		DrawPanelHeader(G, Feed, L"PRIORITY THREAT QUEUE (CLICK)", Danger());
		if (ShownCount == 0)
		{
			PutText(G, L"SYSTEM SECURE.\nPress [D] for Full Attack Demo, then [A] for AI AutoPilot!", SmallFont, Color(175, 210, 232, 255), RectF(Feed.X + 16.0f, Feed.Y + 52.0f, Feed.Width - 32.0f, 50.0f), WrapFormat);
		}
		else
		{
			int MaxRows = (int)((FeedHeight - 52.0f) / 46.0f);
			if (MaxRows > ShownCount)
			{
				MaxRows = ShownCount;
			}
			for (int i = 0; i < MaxRows; i++)
			{
				Alert A = Shown[i];
				Color Tint = TierColor(A.Priority);
				RectF Row(Feed.X + 14.0f, Feed.Y + 46.0f + (float)i * 46.0f, Feed.Width - 28.0f, 38.0f);
				bool Hover = (HoverId == HitAlertRow && HoverArg == i);
				GraphicsPath Path;
				ChamferPath(Path, Row, 6.0f);
				int FillAlpha = 22;
				int BorderAlpha = 85;
				float BorderWidth = 1.1f;
				if (Hover)
				{
					FillAlpha = 72;
					BorderAlpha = 255;
					BorderWidth = 1.5f;
				}
				else if (i == 0)
				{
					FillAlpha = 50;
					BorderAlpha = 225;
				}
				SolidBrush FillBrush(WithAlpha(Tint, FillAlpha));
				G.FillPath(&FillBrush, &Path);
				Pen BorderPen(WithAlpha(Tint, BorderAlpha), BorderWidth);
				G.DrawPath(&BorderPen, &Path);
				SolidBrush Strip(Tint);
				G.FillRectangle(&Strip, Row.X + 1.0f, Row.Y + 6.0f, 3.5f, Row.Height - 12.0f);
				PutText(G, to_wstring(A.Priority), HeadingFont, Tint, RectF(Row.X + 10.0f, Row.Y, 44.0f, Row.Height), NearFormat);
				PutText(G, Widen(RuleName(A.Rule)), BoldFont, Color(255, 255, 255, 255), RectF(Row.X + 58.0f, Row.Y + 2.0f, Row.Width - 68.0f, 18.0f), NearFormat);
				PutText(G, Widen(A.Offender + " -> " + A.Victim), TinyFont, Color(195, 222, 240, 255), RectF(Row.X + 58.0f, Row.Y + 20.0f, Row.Width - 68.0f, 14.0f), NearFormat);
				AddHit(Row, HitAlertRow, i);
			}
		}
		RectF LogBox(X + LeftWidth + MiddleWidth + 2.0f * Gap, Y + FeedHeight + Gap, RightWidth, Height - FeedHeight - Gap);
		HudPanel(G, LogBox, Secondary(), 12.0f);
		DrawPanelHeader(G, LogBox, L"LIVE TELEMETRY LOG", Secondary());
		DrawLogLines(G, LogBox, 44.0f, 17.0f);
	}
	void DrawHeapOps(Graphics& G, float X, float Y, float Width, float Height)
	{
		float Gap = 12.0f;
		float LeftWidth = Width * 0.56f;
		float RightX = X + LeftWidth + Gap;
		float RightWidth = Width - LeftWidth - Gap;
		RectF TreeBox(X, Y, LeftWidth, Height * 0.52f);
		HudPanel(G, TreeBox, Primary(), 12.0f);
		DrawPanelHeader(G, TreeBox, L"BINARY MAX-HEAP TREE  (Hover Node | Height " + to_wstring(System.Alerts.Height()) + L")", Primary());
		int Count = System.Alerts.Count;
		if (Count == 0)
		{
			PutText(G, L"Heap is empty. Press [D] to run Demo.", SmallFont, Color(175, 210, 232, 255), TreeBox, CenterFormat);
		}
		else
		{
			int ShowCount = Count;
			if (ShowCount > 15)
			{
				ShowCount = 15;
			}
			float PosX[15];
			float PosY[15];
			int Levels = 1;
			if (ShowCount >= 8)
			{
				Levels = 4;
			}
			else if (ShowCount >= 4)
			{
				Levels = 3;
			}
			else if (ShowCount >= 2)
			{
				Levels = 2;
			}
			float TopY = TreeBox.Y + 62.0f;
			float BottomY = TreeBox.GetBottom() - 28.0f;
			float StepY = 0.0f;
			if (Levels > 1)
			{
				StepY = (BottomY - TopY) / (float)(Levels - 1);
			}
			for (int i = 0; i < ShowCount; i++)
			{
				int Level = 0;
				int Temp = i + 1;
				while (Temp > 1)
				{
					Temp = Temp / 2;
					Level++;
				}
				PosX[i] = TreeBox.X + 26.0f + (TreeBox.Width - 52.0f) * ((float)(i - ((1 << Level) - 1)) + 0.5f) / (float)(1 << Level);
				PosY[i] = TopY + (float)Level * StepY;
			}
			Pen EdgePen(WithAlpha(Primary(), 165), 1.6f);
			for (int i = 1; i < ShowCount; i++)
			{
				G.DrawLine(&EdgePen, PosX[(i - 1) / 2], PosY[(i - 1) / 2], PosX[i], PosY[i]);
			}
			int HoveredNode = -1;
			for (int i = 0; i < ShowCount; i++)
			{
				Color NodeColor = TierColor(System.Alerts.Items[i].Priority);
				bool Hover = (HoverId == HitHeapNode && HoverArg == i);
				if (Hover)
				{
					HoveredNode = i;
				}
				if (i == 0 || Hover)
				{
					SolidBrush GlowBrush(WithAlpha(NodeColor, 75));
					G.FillEllipse(&GlowBrush, PosX[i] - 23.0f, PosY[i] - 23.0f, 46.0f, 46.0f);
				}
				SolidBrush NodeBrush(NodeColor);
				G.FillEllipse(&NodeBrush, PosX[i] - 17.0f, PosY[i] - 17.0f, 34.0f, 34.0f);
				Pen Ring(Color(210, 255, 255, 255), 1.1f);
				G.DrawEllipse(&Ring, PosX[i] - 17.0f, PosY[i] - 17.0f, 34.0f, 34.0f);
				PutText(G, to_wstring(System.Alerts.Items[i].Priority), TinyFont, Color(255, 5, 8, 14), RectF(PosX[i] - 17.0f, PosY[i] - 17.0f, 34.0f, 34.0f), CenterFormat);
				AddHit(RectF(PosX[i] - 19.0f, PosY[i] - 19.0f, 38.0f, 38.0f), HitHeapNode, i);
			}
			if (HoveredNode >= 0 && HoveredNode < ShowCount)
			{
				Alert& A = System.Alerts.Items[HoveredNode];
				float TipX = PosX[HoveredNode] + 22.0f;
				float TipY = PosY[HoveredNode] - 28.0f;
				if (TipX + 235.0f > TreeBox.GetRight() - 8.0f)
				{
					TipX = PosX[HoveredNode] - 255.0f;
				}
				if (TipY < TreeBox.Y + 42.0f)
				{
					TipY = TreeBox.Y + 42.0f;
				}
				RectF Tip(TipX, TipY, 234.0f, 54.0f);
				HudPanel(G, Tip, TierColor(A.Priority), 6.0f);
				PutText(G, L"Heap[" + to_wstring(HoveredNode) + L"] Alert #" + to_wstring(A.Id) + L" (Prio " + to_wstring(A.Priority) + L")", TinyFont, TierColor(A.Priority), RectF(Tip.X + 8.0f, Tip.Y + 5.0f, Tip.Width - 16.0f, 15.0f), NearFormat);
				PutText(G, Widen(RuleName(A.Rule)), BoldFont, Color(255, 255, 255, 255), RectF(Tip.X + 8.0f, Tip.Y + 20.0f, Tip.Width - 16.0f, 15.0f), NearFormat);
				PutText(G, Widen(A.Offender + " -> " + A.Victim), TinyFont, Color(200, 228, 248, 255), RectF(Tip.X + 8.0f, Tip.Y + 36.0f, Tip.Width - 16.0f, 14.0f), NearFormat);
			}
		}
		RectF StackBox(X, Y + Height * 0.52f + Gap, LeftWidth, Height - Height * 0.52f - Gap);
		HudPanel(G, StackBox, Color(255, 255, 200, 40), 12.0f);
		DrawPanelHeader(G, StackBox, L"UNDO STACK TOWER (LIFO) // DEPTH: " + to_wstring(System.Undo.Size()), Color(255, 255, 200, 40));
		if (System.Undo.Top == 0)
		{
			PutText(G, L"Stack empty. Resolved alerts will pile up here.", SmallFont, Color(175, 210, 232, 255), StackBox, CenterFormat);
		}
		int MaxStack = (int)((StackBox.Height - 48.0f) / 30.0f);
		if (MaxStack > System.Undo.Top)
		{
			MaxStack = System.Undo.Top;
		}
		for (int k = 0; k < MaxStack; k++)
		{
			Action Act = System.Undo.Items[System.Undo.Top - 1 - k];
			RectF Row(StackBox.X + 14.0f, StackBox.Y + 44.0f + (float)k * 30.0f, StackBox.Width - 28.0f, 24.0f);
			int FillAlpha = 24;
			wstring TopSuffix = L"";
			if (k == 0)
			{
				FillAlpha = 64;
				TopSuffix = L"   [TOP]";
			}
			SolidBrush RowBrush(WithAlpha(Primary(), FillAlpha));
			G.FillRectangle(&RowBrush, Row);
			PutText(G, L"#" + to_wstring(Act.Saved.Id) + L"  " + Widen(RuleName(Act.Saved.Rule)) + L"  ->  " + Widen(DecisionName(Act.Type)) + TopSuffix, TinyFont, Color(255, 245, 250, 255), RectF(Row.X + 10.0f, Row.Y, Row.Width - 20.0f, Row.Height), NearFormat);
		}
		RectF Triage(RightX, Y, RightWidth, Height);
		HudPanel(G, Triage, Danger(), 12.0f);
		DrawPanelHeader(G, Triage, L"ANALYST TRIAGE TERMINAL", Danger());
		float HalfButton = (RightWidth - 38.0f) / 2.0f;
		HudButton(G, RectF(RightX + 14.0f, Y + 48.0f, HalfButton, 38.0f), L"POP NEXT ALERT (R)", ButtonReview, 0, Color(255, 42, 255, 165), !HasCurrent && System.Alerts.Count > 0, L"");
		HudButton(G, RectF(RightX + 24.0f + HalfButton, Y + 48.0f, HalfButton, 38.0f), L"UNDO LAST (U)", ButtonUndo, 0, Color(255, 255, 200, 40), System.Undo.Size() > 0, L"");
		if (!HasCurrent)
		{
			PutText(G, L"Click 'POP NEXT ALERT' or toggle 'AI AUTO' in the top bar.", SmallFont, Color(175, 210, 232, 255), RectF(RightX + 18.0f, Y + 110.0f, RightWidth - 36.0f, 60.0f), WrapFormat);
		}
		else
		{
			Color Tint = TierColor(Current.Priority);
			PutText(G, L"ALERT #" + to_wstring(Current.Id) + L" // " + Widen(RuleName(Current.Rule)), HeadingFont, Tint, RectF(RightX + 18.0f, Y + 108.0f, RightWidth - 36.0f, 26.0f), NearFormat);
			PutText(G, L"Priority: " + to_wstring(Current.Priority) + L"  |  Time: " + Widen(FormatTime(Current.Time)), SmallFont, Color(240, 248, 255, 255), RectF(RightX + 18.0f, Y + 140.0f, RightWidth - 36.0f, 22.0f), NearFormat);
			PutText(G, L"Offender: " + Widen(Current.Offender) + L"  ->  Target: " + Widen(Current.Victim), SmallFont, Color(240, 248, 255, 255), RectF(RightX + 18.0f, Y + 168.0f, RightWidth - 36.0f, 22.0f), NearFormat);
			PutText(G, Widen(Current.Description), SmallFont, Color(195, 222, 240, 255), RectF(RightX + 18.0f, Y + 200.0f, RightWidth - 36.0f, 60.0f), WrapFormat);
			HudButton(G, RectF(RightX + 14.0f, Triage.GetBottom() - 96.0f, HalfButton, 38.0f), L"DISMISS", ButtonDismiss, 0, Color(255, 42, 255, 165), true, L"");
			HudButton(G, RectF(RightX + 24.0f + HalfButton, Triage.GetBottom() - 96.0f, HalfButton, 38.0f), L"ESCALATE", ButtonEscalate, 0, Color(255, 255, 130, 15), true, L"");
			HudButton(G, RectF(RightX + 14.0f, Triage.GetBottom() - 50.0f, HalfButton, 38.0f), L"BLOCK IP", ButtonBlock, 0, Danger(), true, L"");
			HudButton(G, RectF(RightX + 24.0f + HalfButton, Triage.GetBottom() - 50.0f, HalfButton, 38.0f), L"DEFER", ButtonDefer, 0, Primary(), true, L"");
		}
	}
	void DrawShootingStarEdge(Graphics& G, float X1, float Y1, float X2, float Y2, Color Tint, float Width, bool IsPath, int Seed)
	{
		float DeltaX = X2 - X1;
		float DeltaY = Y2 - Y1;
		float Length = sqrtf(DeltaX * DeltaX + DeltaY * DeltaY);
		if (Length < 1.0f)
		{
			return;
		}
		if (IsPath)
		{
			Pen Halo(WithAlpha(Tint, 95), Width + 6.0f);
			G.DrawLine(&Halo, X1, Y1, X2, Y2);
		}
		int LineAlpha = 80;
		if (IsPath)
		{
			LineAlpha = 245;
		}
		Pen Line(WithAlpha(Tint, LineAlpha), Width);
		G.DrawLine(&Line, X1, Y1, X2, Y2);
		int Period = 1400 + (Seed % 5) * 250;
		if (IsPath)
		{
			Period = 850;
		}
		float T = Phase(Period) + (float)(Seed % 10) * 0.1f;
		if (T > 1.0f)
		{
			T = T - 1.0f;
		}
		float TailOffset = 0.10f;
		if (IsPath)
		{
			TailOffset = 0.18f;
		}
		float TailT = LargerOf(0.0f, T - TailOffset);
		float StarX = X1 + DeltaX * T;
		float StarY = Y1 + DeltaY * T;
		float TailX = X1 + DeltaX * TailT;
		float TailY = Y1 + DeltaY * TailT;
		Color StarColor = Tint;
		int TailAlpha = 145;
		float TailWidth = 1.6f;
		float FlareSize = 5.5f;
		if (IsPath)
		{
			StarColor = Color(255, 255, 255, 255);
			TailAlpha = 235;
			TailWidth = 2.6f;
			FlareSize = 9.5f;
		}
		Pen TailPen(WithAlpha(StarColor, TailAlpha), TailWidth);
		G.DrawLine(&TailPen, TailX, TailY, StarX, StarY);
		DrawStarFlare(G, StarX, StarY, FlareSize, StarColor);
	}
	void DrawRadarNet(Graphics& G, float X, float Y, float Width, float Height)
	{
		float Gap = 12.0f;
		float LeftWidth = Width * 0.66f;
		RectF RadarBox(X, Y, LeftWidth, Height);
		HudPanel(G, RadarBox, Primary(), 14.0f);
		DrawPanelHeader(G, RadarBox, L"NETWORK ATTACK GRAPH // LIVE BFS RADAR", Primary());
		HudButton(G, RectF(RadarBox.GetRight() - 155.0f, RadarBox.Y + 6.0f, 140.0f, 26.0f), L"AUTO-TRACE BFS", ButtonAutoTrace, 0, Danger(), true, L"");
		float CenterX = RadarBox.X + RadarBox.Width * 0.5f;
		float CenterY = RadarBox.Y + RadarBox.Height * 0.54f;
		float MaxRadius = SmallerOf(RadarBox.Width, RadarBox.Height) * 0.40f;
		Pen RadarPen(WithAlpha(Primary(), 48), 1.0f);
		for (int i = 1; i <= 3; i++)
		{
			G.DrawEllipse(&RadarPen, CenterX - MaxRadius * (float)i / 3.0f, CenterY - MaxRadius * (float)i / 3.0f, MaxRadius * 2.0f * (float)i / 3.0f, MaxRadius * 2.0f * (float)i / 3.0f);
		}
		G.DrawLine(&RadarPen, CenterX - MaxRadius, CenterY, CenterX + MaxRadius, CenterY);
		G.DrawLine(&RadarPen, CenterX, CenterY - MaxRadius, CenterX, CenterY + MaxRadius);
		float Sweep = Phase(3800) * 360.0f;
		SolidBrush SweepBrush(WithAlpha(Primary(), 36));
		G.FillPie(&SweepBrush, CenterX - MaxRadius, CenterY - MaxRadius, MaxRadius * 2.0f, MaxRadius * 2.0f, Sweep, 42.0f);
		float PingPhase = Phase(3200);
		Pen PingPen(WithAlpha(Primary(), (int)(110.0f * (1.0f - PingPhase))), 1.6f);
		G.DrawEllipse(&PingPen, CenterX - MaxRadius * PingPhase, CenterY - MaxRadius * PingPhase, MaxRadius * 2.0f * PingPhase, MaxRadius * 2.0f * PingPhase);
		Graph& Net = System.Network;
		int Count = Net.NodeCount;
		if (Count == 0)
		{
			PutText(G, L"No traffic mapped yet.\nPress [D] to simulate a multi-stage attack.", SmallFont, Color(175, 210, 232, 255), RectF(CenterX - 220.0f, CenterY - 24.0f, 440.0f, 48.0f), CenterFormat);
		}
		int Divisor = Count;
		if (Divisor < 1)
		{
			Divisor = 1;
		}
		for (int i = 0; i < Count; i++)
		{
			float Angle = -1.5707963f + 6.2831853f * (float)i / (float)Divisor;
			float Radius = MaxRadius * 0.58f;
			if (IsExternal(Net.Names[i]))
			{
				Radius = MaxRadius * 0.96f;
			}
			NodeX[i] = CenterX + cosf(Angle) * Radius;
			NodeY[i] = CenterY + sinf(Angle) * Radius;
		}
		int Path[50];
		int PathLength = 0;
		int SourceIndex = Net.FindNode(SelectedSource);
		int TargetIndex = Net.FindNode(SelectedTarget);
		if (SourceIndex != -1 && TargetIndex != -1)
		{
			PathLength = Net.ShortestPath(SourceIndex, TargetIndex, Path);
		}
		bool Marked[50];
		for (int i = 0; i < 50; i++)
		{
			Marked[i] = false;
		}
		int Blast = 0;
		if (SourceIndex != -1 && TargetIndex == -1)
		{
			Blast = Net.Reachable(SourceIndex, Marked);
		}
		for (int i = 0; i < Count; i++)
		{
			Edge* Temp = Net.Adjacency[i];
			while (Temp != nullptr)
			{
				DrawShootingStarEdge(G, NodeX[i], NodeY[i], NodeX[Temp->To], NodeY[Temp->To], Primary(), 1.1f, false, i * 7 + Temp->To);
				Temp = Temp->Next;
			}
		}
		for (int i = 0; i + 1 < PathLength; i++)
		{
			DrawShootingStarEdge(G, NodeX[Path[i]], NodeY[Path[i]], NodeX[Path[i + 1]], NodeY[Path[i + 1]], Danger(), 2.8f, true, i * 13);
		}
		float Beat = Pulse();
		for (int i = 0; i < Count; i++)
		{
			Color NodeColor = Primary();
			if (IsExternal(Net.Names[i]))
			{
				NodeColor = Color(255, 255, 130, 15);
			}
			if (Net.Names[i] == SelectedSource)
			{
				NodeColor = Color(255, 42, 255, 165);
			}
			if (Net.Names[i] == SelectedTarget)
			{
				NodeColor = Danger();
			}
			if (Marked[i])
			{
				Pen BlastPen(WithAlpha(Danger(), 125 + (int)(120.0f * Beat)), 1.8f);
				G.DrawEllipse(&BlastPen, NodeX[i] - 17.0f - 3.0f * Beat, NodeY[i] - 17.0f - 3.0f * Beat, 34.0f + 6.0f * Beat, 34.0f + 6.0f * Beat);
			}
			if (Net.Names[i] == SelectedSource || Net.Names[i] == SelectedTarget)
			{
				Pen SelectedRing(NodeColor, 2.0f);
				G.DrawEllipse(&SelectedRing, NodeX[i] - 15.0f, NodeY[i] - 15.0f, 30.0f, 30.0f);
			}
			IPProfile* NodeProfile = System.Profiles.Find(Net.Names[i]);
			if (NodeProfile != nullptr && NodeProfile->Blocked)
			{
				Pen DashPen(Danger(), 1.6f);
				DashPen.SetDashStyle(DashStyleDash);
				G.DrawEllipse(&DashPen, NodeX[i] - 14.0f, NodeY[i] - 14.0f, 28.0f, 28.0f);
			}
			GlowDot(G, NodeX[i], NodeY[i], 8.5f, NodeColor, 0.6f);
			PutText(G, Widen(Net.Names[i]), TinyFont, Color(245, 250, 255, 255), RectF(NodeX[i] - 60.0f, NodeY[i] + 12.0f, 120.0f, 16.0f), CenterFormat);
			AddHit(RectF(NodeX[i] - 16.0f, NodeY[i] - 16.0f, 32.0f, 32.0f), HitNode, i);
		}
		RectF Inspector(X + LeftWidth + Gap, Y, Width - LeftWidth - Gap, Height);
		HudPanel(G, Inspector, Danger(), 12.0f);
		DrawPanelHeader(G, Inspector, L"BFS PATH DOSSIER", Danger());
		int MaxRows = (int)((Inspector.Height - 84.0f - 210.0f) / 26.0f);
		if (MaxRows < 1)
		{
			MaxRows = 1;
		}
		if (PathLength > 0)
		{
			PutText(G, L"SHORTEST PATH (" + to_wstring(PathLength - 1) + L" HOPS):", BoldFont, Primary(), RectF(Inspector.X + 16.0f, Inspector.Y + 52.0f, Inspector.Width - 32.0f, 22.0f), NearFormat);
			for (int i = 0; i < PathLength && i < MaxRows; i++)
			{
				PutText(G, to_wstring(i + 1) + L".  " + Widen(Net.Names[Path[i]]), SmallFont, Color(245, 250, 255, 255), RectF(Inspector.X + 20.0f, Inspector.Y + 84.0f + (float)i * 26.0f, Inspector.Width - 40.0f, 22.0f), NearFormat);
			}
		}
		else if (SourceIndex != -1)
		{
			PutText(G, L"SOURCE LOCKED:", BoldFont, Primary(), RectF(Inspector.X + 16.0f, Inspector.Y + 52.0f, Inspector.Width - 32.0f, 22.0f), NearFormat);
			PutText(G, Widen(SelectedSource), SmallFont, Color(245, 250, 255, 255), RectF(Inspector.X + 20.0f, Inspector.Y + 78.0f, Inspector.Width - 40.0f, 22.0f), NearFormat);
			PutText(G, L"BLAST RADIUS: " + to_wstring(Blast) + L" reachable node(s)", BoldFont, Danger(), RectF(Inspector.X + 16.0f, Inspector.Y + 108.0f, Inspector.Width - 32.0f, 22.0f), NearFormat);
			int Row = 0;
			for (int i = 0; i < Count && Row < MaxRows - 3; i++)
			{
				if (Marked[i])
				{
					PutText(G, L" > " + Widen(Net.Names[i]), SmallFont, Color(235, 245, 255, 255), RectF(Inspector.X + 20.0f, Inspector.Y + 136.0f + (float)Row * 24.0f, Inspector.Width - 40.0f, 22.0f), NearFormat);
					Row++;
				}
			}
			PutText(G, L"Click another node to trace a path.", TinyFont, Color(175, 210, 232, 255), RectF(Inspector.X + 16.0f, Inspector.GetBottom() - 190.0f, Inspector.Width - 32.0f, 18.0f), NearFormat);
		}
		else
		{
			PutText(G, L"Click 'AUTO-TRACE BFS' or select any 2 nodes on the radar to trace attack paths.", SmallFont, Color(175, 210, 232, 255), RectF(Inspector.X + 16.0f, Inspector.Y + 54.0f, Inspector.Width - 32.0f, 60.0f), WrapFormat);
		}
		float LegendY = Inspector.GetBottom() - 168.0f;
		Pen Separator(WithAlpha(Danger(), 75), 1.0f);
		G.DrawLine(&Separator, Inspector.X + 14.0f, LegendY - 6.0f, Inspector.GetRight() - 14.0f, LegendY - 6.0f);
		PutText(G, L"NODES: " + to_wstring(Count) + L"   EDGES: " + to_wstring(Net.EdgeCount()), TinyFont, Color(225, 240, 252, 255), RectF(Inspector.X + 16.0f, LegendY, Inspector.Width - 32.0f, 16.0f), NearFormat);
		if (SourceIndex != -1)
		{
			PutText(G, L"OUT-DEG: " + to_wstring(Net.OutDegree[SourceIndex]) + L"   IN-DEG: " + to_wstring(Net.InDegree[SourceIndex]), TinyFont, Color(225, 240, 252, 255), RectF(Inspector.X + 16.0f, LegendY + 18.0f, Inspector.Width - 32.0f, 16.0f), NearFormat);
		}
		Color LegendColors[3] = { Color(255, 255, 130, 15), Primary(), Color(255, 42, 255, 165) };
		wstring LegendNames[3] = { L"External", L"Internal", L"Source" };
		for (int i = 0; i < 3; i++)
		{
			float LegendX = Inspector.X + 16.0f + (float)i * ((Inspector.Width - 32.0f) / 3.0f);
			SolidBrush LegendBrush(LegendColors[i]);
			G.FillEllipse(&LegendBrush, LegendX, LegendY + 42.0f, 8.0f, 8.0f);
			PutText(G, LegendNames[i], TinyFont, Color(205, 230, 248, 255), RectF(LegendX + 12.0f, LegendY + 38.0f, 70.0f, 16.0f), NearFormat);
		}
		bool SourceBlocked = false;
		if (SourceIndex != -1)
		{
			IPProfile* SourceProfile = System.Profiles.Find(SelectedSource);
			if (SourceProfile != nullptr && SourceProfile->Blocked)
			{
				SourceBlocked = true;
			}
		}
		wstring BlockLabel = L"QUARANTINE SOURCE";
		if (SourceBlocked)
		{
			BlockLabel = L"RELEASE SOURCE";
		}
		HudButton(G, RectF(Inspector.X + 14.0f, Inspector.GetBottom() - 96.0f, Inspector.Width - 28.0f, 38.0f), BlockLabel, ButtonToggleBlockNode, 0, Danger(), SourceIndex != -1, L"");
		HudButton(G, RectF(Inspector.X + 14.0f, Inspector.GetBottom() - 50.0f, Inspector.Width - 28.0f, 38.0f), L"CLEAR SELECTION", ButtonClearPath, 0, Primary(), SourceIndex != -1, L"");
	}
	void DrawHashView(Graphics& G, float X, float Y, float Width, float Height)
	{
		HudPanel(G, RectF(X, Y, Width, 175.0f), Color(255, 42, 255, 165), 12.0f);
		DrawPanelHeader(G, RectF(X, Y, Width, 175.0f), L"53-BUCKET HASH MATRIX  (Click Bucket | Entries: " + to_wstring(System.Profiles.Count) + L" | Chain: " + to_wstring(System.Profiles.LongestChain()) + L")", Color(255, 42, 255, 165));
		float CellWidth = (Width - 32.0f - 26.0f * 4.0f) / 27.0f;
		for (int i = 0; i < 53; i++)
		{
			int Length = 0;
			ProfileNode* Temp = System.Profiles.Buckets[i];
			while (Temp != nullptr)
			{
				Length++;
				Temp = Temp->Next;
			}
			RectF Cell(X + 16.0f + (float)(i % 27) * (CellWidth + 4.0f), Y + 48.0f + (float)(i / 27) * 56.0f, CellWidth, 48.0f);
			Color CellColor = Primary();
			if (Length >= 2)
			{
				CellColor = Danger();
			}
			else if (Length == 1)
			{
				CellColor = Color(255, 42, 255, 165);
			}
			bool Hover = (HoverId == HitBucket && HoverArg == i);
			int FillAlpha = 18;
			if (SelectedBucket == i)
			{
				FillAlpha = 185;
			}
			else if (Length > 0)
			{
				if (Hover)
				{
					FillAlpha = 150;
				}
				else
				{
					FillAlpha = 110;
				}
			}
			int BorderAlpha = 45;
			if (Length > 0)
			{
				BorderAlpha = 225;
			}
			float BorderWidth = 1.0f;
			if (SelectedBucket == i)
			{
				BorderWidth = 2.0f;
			}
			SolidBrush CellBrush(WithAlpha(CellColor, FillAlpha));
			G.FillRectangle(&CellBrush, Cell);
			Pen CellBorder(WithAlpha(CellColor, BorderAlpha), BorderWidth);
			G.DrawRectangle(&CellBorder, Cell);
			PutText(G, to_wstring(i), TinyFont, Color(190, 225, 245, 255), RectF(Cell.X, Cell.Y + 4.0f, Cell.Width, 14.0f), CenterFormat);
			wstring CountText = L"-";
			if (Length > 0)
			{
				CountText = to_wstring(Length);
			}
			PutText(G, CountText, BoldFont, Color(255, 255, 255, 255), RectF(Cell.X, Cell.Y + 22.0f, Cell.Width, 18.0f), CenterFormat);
			if (Length > 0)
			{
				AddHit(Cell, HitBucket, i);
			}
		}
		float BottomY = Y + 187.0f;
		float BottomHeight = Height - 187.0f;
		float LeftWidth = Width * 0.65f;
		RectF ProfileBox(X, BottomY, LeftWidth, BottomHeight);
		HudPanel(G, ProfileBox, Primary(), 12.0f);
		wstring ProfileTitle = L"IP RISK PROFILES & SEPARATE CHAINING";
		if (SelectedBucket >= 0)
		{
			ProfileTitle = L"SEPARATE CHAINING // BUCKET [" + to_wstring(SelectedBucket) + L"]";
		}
		DrawPanelHeader(G, ProfileBox, ProfileTitle, Primary());
		float StartY = ProfileBox.Y + 46.0f;
		if (SelectedBucket >= 0)
		{
			float ChainX = ProfileBox.X + 16.0f;
			float ChainY = ProfileBox.Y + 48.0f;
			Pen ArrowPen(Primary(), 1.8f);
			ProfileNode* CurrentNode = System.Profiles.Buckets[SelectedBucket];
			while (CurrentNode != nullptr)
			{
				RectF NodeBox(ChainX, ChainY, 128.0f, 26.0f);
				SolidBrush NodeFill(WithAlpha(Primary(), 65));
				G.FillRectangle(&NodeFill, NodeBox);
				Pen NodeBorder(Primary(), 1.2f);
				G.DrawRectangle(&NodeBorder, NodeBox);
				PutText(G, Widen(CurrentNode->Key), TinyFont, Color(255, 255, 255, 255), NodeBox, CenterFormat);
				G.DrawLine(&ArrowPen, ChainX + 128.0f, ChainY + 13.0f, ChainX + 146.0f, ChainY + 13.0f);
				ChainX = ChainX + 148.0f;
				if (ChainX + 130.0f > ProfileBox.GetRight() - 16.0f)
				{
					break;
				}
				CurrentNode = CurrentNode->Next;
			}
			PutText(G, L"NULL", TinyFont, Danger(), RectF(ChainX, ChainY, 48.0f, 26.0f), NearFormat);
			StartY = ProfileBox.Y + 84.0f;
		}
		int RowIndex = 0;
		int MaxRows = (int)((ProfileBox.GetBottom() - StartY - 12.0f) / 30.0f);
		for (int i = 0; i < 53 && RowIndex < MaxRows; i++)
		{
			if (SelectedBucket >= 0 && i != SelectedBucket)
			{
				continue;
			}
			ProfileNode* Temp = System.Profiles.Buckets[i];
			while (Temp != nullptr && RowIndex < MaxRows)
			{
				RectF Row(ProfileBox.X + 14.0f, StartY + (float)RowIndex * 30.0f, ProfileBox.Width - 28.0f, 24.0f);
				int RowAlpha = 14;
				if (RowIndex % 2 == 0)
				{
					RowAlpha = 30;
				}
				SolidBrush RowBrush(Color((BYTE)RowAlpha, 255, 255, 255));
				G.FillRectangle(&RowBrush, Row);
				Color TextColor = Color(238, 248, 255, 255);
				if (Temp->Data.Blocked)
				{
					TextColor = Danger();
				}
				PutText(G, L"[" + to_wstring(i) + L"]  " + Widen(Temp->Key) + L"   |   Events: " + to_wstring(Temp->Data.TotalEvents) + L"   Alerts: " + to_wstring(Temp->Data.AlertCount) + L"   Risk: " + to_wstring(Temp->Data.RiskScore), SmallFont, TextColor, RectF(Row.X + 10.0f, Row.Y, Row.Width - 20.0f, Row.Height), NearFormat);
				RowIndex++;
				Temp = Temp->Next;
			}
		}
		RectF QuarantineBox(X + LeftWidth + 12.0f, BottomY, Width - LeftWidth - 12.0f, BottomHeight);
		HudPanel(G, QuarantineBox, Danger(), 12.0f);
		DrawPanelHeader(G, QuarantineBox, L"QUARANTINE VAULT (CLICK TO UNBLOCK)", Danger());
		if (BlockedShown == 0)
		{
			PutText(G, L"Vault empty.\nNo IPs are blocked.", SmallFont, Color(175, 210, 232, 255), QuarantineBox, CenterFormat);
		}
		for (int i = 0; i < BlockedShown && i < 8; i++)
		{
			HudButton(G, RectF(QuarantineBox.X + 14.0f, QuarantineBox.Y + 46.0f + (float)i * 36.0f, QuarantineBox.Width - 28.0f, 30.0f), Widen(BlockedNames[i]) + L"  [UNBLOCK]", HitUnblock, i, Danger(), true, L"");
		}
		if (BlockedTotal > 8)
		{
			PutText(G, L"+" + to_wstring(BlockedTotal - 8) + L" more in vault", TinyFont, Color(205, 230, 248, 255), RectF(QuarantineBox.X + 14.0f, QuarantineBox.Y + 46.0f + 8.0f * 36.0f, QuarantineBox.Width - 28.0f, 18.0f), NearFormat);
		}
	}
	void DrawSimLab(Graphics& G, float X, float Y, float Width, float Height)
	{
		float LeftWidth = 340.0f;
		RectF Lab(X, Y, LeftWidth, Height);
		HudPanel(G, Lab, Danger(), 12.0f);
		DrawPanelHeader(G, Lab, L"ATTACK SIMULATION LAB", Danger());
		wstring Labels[8] = { L"Normal Traffic", L"Full Demo", L"Brute Force", L"Port Scan", L"Exfiltration", L"Blacklisted IP", L"Off-Hours", L"Lateral Move" };
		int Ids[8] = { ButtonNormal, ButtonDemo, ButtonBrute, ButtonScan, ButtonExfil, ButtonBlacklist, ButtonOffHours, ButtonLateral };
		float ButtonWidth = (LeftWidth - 38.0f) / 2.0f;
		for (int i = 0; i < 8; i++)
		{
			Color Accent = Danger();
			if (i == 0)
			{
				Accent = Primary();
			}
			HudButton(G, RectF(X + 14.0f + (float)(i % 2) * (ButtonWidth + 10.0f), Y + 52.0f + (float)(i / 2) * 44.0f, ButtonWidth, 36.0f), Labels[i], Ids[i], 0, Accent, true, L"");
		}
		wstring QueueBadge = L"";
		if (System.Incoming.Size() > 0)
		{
			QueueBadge = to_wstring(System.Incoming.Size());
		}
		HudButton(G, RectF(X + 14.0f, Y + 245.0f, LeftWidth - 28.0f, 38.0f), L"PROCESS QUEUE", ButtonProcess, 0, Primary(), System.Incoming.Size() > 0, QueueBadge);
		HudButton(G, RectF(X + 14.0f, Y + 295.0f, ButtonWidth, 36.0f), L"EXPORT TXT", ButtonExport, 0, Color(255, 42, 255, 165), true, L"");
		HudButton(G, RectF(X + 24.0f + ButtonWidth, Y + 295.0f, ButtonWidth, 36.0f), L"RESET ALL", ButtonReset, 0, Danger(), true, L"");
		float StatsY = Y + 352.0f;
		Pen Separator(WithAlpha(Danger(), 75), 1.0f);
		G.DrawLine(&Separator, X + 14.0f, StatsY - 8.0f, X + LeftWidth - 14.0f, StatsY - 8.0f);
		PutText(G, L"LIVE SYSTEM STATS", BoldFont, Primary(), RectF(X + 14.0f, StatsY, LeftWidth - 28.0f, 20.0f), NearFormat);
		wstring StatLabels[8] = { L"Events processed", L"Events dropped", L"Alerts raised", L"Alerts pending", L"Auto-blocks", L"Heap height", L"Hash load factor", L"Longest chain" };
		wstring StatValues[8] = { to_wstring(System.EventsProcessed), to_wstring(System.EventsDropped), to_wstring(System.AlertsRaised), to_wstring(System.Alerts.Count), to_wstring(System.AutoBlocks), to_wstring(System.Alerts.Height()), Fixed2(System.Profiles.LoadFactor()), to_wstring(System.Profiles.LongestChain()) };
		for (int i = 0; i < 8; i++)
		{
			RectF Row(X + 14.0f, StatsY + 26.0f + (float)i * 24.0f, LeftWidth - 28.0f, 22.0f);
			int RowAlpha = 14;
			if (i % 2 == 0)
			{
				RowAlpha = 28;
			}
			SolidBrush RowBrush(Color((BYTE)RowAlpha, 255, 255, 255));
			G.FillRectangle(&RowBrush, Row);
			PutText(G, StatLabels[i], TinyFont, Color(205, 230, 248, 255), RectF(Row.X + 8.0f, Row.Y, Row.Width - 16.0f, Row.Height), NearFormat);
			PutText(G, StatValues[i], BoldFont, Color(255, 255, 255, 255), RectF(Row.X + 8.0f, Row.Y, Row.Width - 16.0f, Row.Height), FarFormat);
		}
		PutText(G, L"[D] Demo  [P] Process  [R] Pop  [U] Undo\n[L] Live  [A] AutoPilot  [T] Theme  [N] Traffic\n[E] Export  [1-5] Switch view", TinyFont, Color(160, 210, 235, 250), RectF(X + 14.0f, Lab.GetBottom() - 62.0f, LeftWidth - 28.0f, 52.0f), WrapFormat);
		float RightX = X + LeftWidth + 12.0f;
		float RightWidth = Width - LeftWidth - 12.0f;
		float TopHeight = Height * 0.48f;
		RectF ChartPanel(RightX, Y, RightWidth, TopHeight);
		HudPanel(G, ChartPanel, Secondary(), 12.0f);
		DrawPanelHeader(G, ChartPanel, L"THREAT RULE ANALYTICS // LIVE DISTRIBUTION", Secondary());
		int Largest = 1;
		int Sum = 0;
		for (int i = 0; i < 6; i++)
		{
			if (System.RuleCounts[i] > Largest)
			{
				Largest = System.RuleCounts[i];
			}
			Sum = Sum + System.RuleCounts[i];
		}
		Color Tints[6] = { Color(255, 255, 130, 15), Danger(), Color(255, 255, 220, 20), Secondary(), Primary(), Color(255, 42, 255, 165) };
		float BarMax = LargerOf(40.0f, RightWidth - 400.0f);
		float RowHeight = (TopHeight - 58.0f) / 6.0f;
		for (int i = 0; i < 6; i++)
		{
			float RowY = ChartPanel.Y + 46.0f + (float)i * RowHeight;
			PutText(G, Widen(RuleName(i)), TinyFont, Color(238, 248, 255, 255), RectF(ChartPanel.X + 16.0f, RowY, 155.0f, RowHeight), NearFormat);
			float BarWidth = BarMax * (float)System.RuleCounts[i] / (float)Largest;
			if (System.RuleCounts[i] > 0 && BarWidth < 10.0f)
			{
				BarWidth = 10.0f;
			}
			SolidBrush Track(Color(24, 255, 255, 255));
			G.FillRectangle(&Track, ChartPanel.X + 175.0f, RowY + RowHeight * 0.5f - 5.0f, BarMax, 10.0f);
			if (BarWidth > 0.0f)
			{
				SolidBrush BarBrush(Tints[i]);
				G.FillRectangle(&BarBrush, ChartPanel.X + 175.0f, RowY + RowHeight * 0.5f - 5.0f, BarWidth, 10.0f);
			}
			PutText(G, to_wstring(System.RuleCounts[i]), BoldFont, Color(255, 255, 255, 255), RectF(ChartPanel.X + 183.0f + BarMax + 4.0f, RowY, 36.0f, RowHeight), NearFormat);
		}
		float DonutX = ChartPanel.GetRight() - 96.0f;
		float DonutY = ChartPanel.Y + TopHeight * 0.56f;
		float DonutRadius = 56.0f;
		if (Sum == 0)
		{
			Pen EmptyPen(Color(55, 255, 255, 255), 12.0f);
			G.DrawEllipse(&EmptyPen, DonutX - DonutRadius, DonutY - DonutRadius, DonutRadius * 2.0f, DonutRadius * 2.0f);
			PutText(G, L"0", HeadingFont, Color(180, 220, 240, 255), RectF(DonutX - 36.0f, DonutY - 14.0f, 72.0f, 28.0f), CenterFormat);
		}
		else
		{
			float Angle = -90.0f;
			for (int i = 0; i < 6; i++)
			{
				if (System.RuleCounts[i] <= 0)
				{
					continue;
				}
				float Sweep = 360.0f * (float)System.RuleCounts[i] / (float)Sum;
				Pen SlicePen(Tints[i], 14.0f);
				G.DrawArc(&SlicePen, DonutX - DonutRadius, DonutY - DonutRadius, DonutRadius * 2.0f, DonutRadius * 2.0f, Angle, Sweep);
				Angle = Angle + Sweep;
			}
			PutText(G, to_wstring(Sum), HeadingFont, Color(255, 255, 255, 255), RectF(DonutX - 36.0f, DonutY - 18.0f, 72.0f, 24.0f), CenterFormat);
			PutText(G, L"ALERTS", TinyFont, Primary(), RectF(DonutX - 36.0f, DonutY + 6.0f, 72.0f, 16.0f), CenterFormat);
		}
		RectF LogPanel(RightX, Y + TopHeight + 12.0f, RightWidth, Height - TopHeight - 12.0f);
		HudPanel(G, LogPanel, Primary(), 12.0f);
		DrawPanelHeader(G, LogPanel, L"SYSTEM ACTIVITY LOG", Primary());
		DrawLogLines(G, LogPanel, 46.0f, 18.0f);
	}
	void DrawLogLines(Graphics& G, RectF Area, float Top, float Step)
	{
		int Lines = (int)((Area.Height - Top - 12.0f) / Step);
		if (Lines > System.Log.Size())
		{
			Lines = System.Log.Size();
		}
		if (Lines < 0)
		{
			Lines = 0;
		}
		int Start = System.Log.Size() - Lines;
		for (int k = 0; k < Lines; k++)
		{
			string Line = System.Log.At(Start + k);
			Color Tint = Color(220, 238, 250, 255);
			if (Line.compare(0, 6, "[ALERT") == 0)
			{
				Tint = Color(255, 255, 200, 40);
			}
			else if (Line.compare(0, 11, "[AUTO-BLOCK") == 0)
			{
				Tint = Danger();
			}
			PutText(G, Widen(Line), TinyFont, Tint, RectF(Area.X + 14.0f, Area.Y + Top + (float)k * Step, Area.Width - 28.0f, Step), NearFormat);
		}
	}
	void DrawToast(Graphics& G, float Width)
	{
		DWORD Now = GetTickCount();
		if (ToastUntil <= Now || ToastTitle == L"")
		{
			return;
		}
		DWORD Remaining = ToastUntil - Now;
		float Slide = 1.0f - EaseOutCubic(LargerOf(0.0f, (float)(3400 - (int)Remaining)) / 360.0f);
		RectF Box(Width - 394.0f + Slide * 420.0f, 78.0f, 380.0f, 60.0f);
		HudPanel(G, Box, ToastColor, 8.0f);
		DrawShield(G, Box.X + 28.0f, Box.Y + 28.0f, 12.0f, ToastColor, 0.6f);
		PutText(G, ToastTitle, BoldFont, ToastColor, RectF(Box.X + 50.0f, Box.Y + 8.0f, Box.Width - 60.0f, 18.0f), NearFormat);
		PutText(G, ToastMsg, TinyFont, Color(255, 245, 250, 255), RectF(Box.X + 50.0f, Box.Y + 28.0f, Box.Width - 60.0f, 18.0f), NearFormat);
		SolidBrush Bar(ToastColor);
		G.FillRectangle(&Bar, Box.X + 14.0f, Box.GetBottom() - 6.0f, (Box.Width - 28.0f) * ((float)Remaining / 3400.0f), 2.5f);
	}
	void DrawBootOverlay(Graphics& G, float Width, float Height)
	{
		if (BootDone)
		{
			return;
		}
		DWORD Elapsed = GetTickCount() - StartTick;
		if (Elapsed >= 1850)
		{
			BootDone = true;
			return;
		}
		float Progress = SmallerOf(1.0f, (float)Elapsed / 1700.0f);
		int Alpha = 255;
		if (Elapsed > 1500)
		{
			Alpha = (int)(255.0f * (1850.0f - (float)Elapsed) / 350.0f);
		}
		if (Alpha < 0)
		{
			Alpha = 0;
		}
		SolidBrush Veil(Color((BYTE)(Alpha * 245 / 255), 5, 7, 18));
		G.FillRectangle(&Veil, 0.0f, 0.0f, Width, Height);
		float CenterX = Width * 0.5f;
		float CenterY = Height * 0.42f;
		Pen OuterPen(WithAlpha(Primary(), Alpha), 3.0f);
		Pen InnerPen(WithAlpha(Secondary(), Alpha), 2.2f);
		G.DrawArc(&OuterPen, CenterX - 76.0f, CenterY - 76.0f, 152.0f, 152.0f, Phase(1600) * 360.0f, 220.0f);
		G.DrawArc(&InnerPen, CenterX - 56.0f, CenterY - 56.0f, 112.0f, 112.0f, 360.0f - Phase(2200) * 360.0f, 240.0f);
		DrawShield(G, CenterX, CenterY, 30.0f, Primary(), Pulse());
		PutText(G, L"CYBERGUARD SYSTEM", HeroFont, Color((BYTE)Alpha, 255, 255, 255), RectF(CenterX - 280.0f, CenterY + 92.0f, 560.0f, 44.0f), CenterFormat);
		PutText(G, L"INITIALIZING AI THREAT MONITOR & 5 DATA STRUCTURES", TinyFont, WithAlpha(Primary(), Alpha), RectF(CenterX - 280.0f, CenterY + 138.0f, 560.0f, 18.0f), CenterFormat);
		RectF BarArea(CenterX - 190.0f, CenterY + 168.0f, 380.0f, 8.0f);
		SolidBrush BarBackground(Color((BYTE)(Alpha / 5), 255, 255, 255));
		G.FillRectangle(&BarBackground, BarArea);
		if (Progress > 0.01f)
		{
			LinearGradientBrush BarGradient(BarArea, WithAlpha(Primary(), Alpha), WithAlpha(Secondary(), Alpha), LinearGradientModeHorizontal);
			G.FillRectangle(&BarGradient, BarArea.X, BarArea.Y, BarArea.Width * Progress, BarArea.Height);
		}
		PutText(G, to_wstring((int)(Progress * 100.0f)) + L"%", TinyFont, WithAlpha(Primary(), Alpha), RectF(CenterX - 190.0f, CenterY + 180.0f, 380.0f, 16.0f), CenterFormat);
	}
	void Render(HDC Context)
	{
		RECT Client;
		GetClientRect(Window, &Client);
		int Width = Client.right;
		int Height = Client.bottom;
		if (Width < 2 || Height < 2)
		{
			return;
		}
		if (BackBuffer == nullptr || BufferWidth != Width || BufferHeight != Height)
		{
			delete BackBuffer;
			BackBuffer = new Bitmap(Width, Height, PixelFormat32bppPARGB);
			BufferWidth = Width;
			BufferHeight = Height;
		}
		Scale = SmallerOf((float)Width / 1360.0f, (float)Height / 800.0f);
		if (Scale < 0.4f)
		{
			Scale = 0.4f;
		}
		float DesignWidth = (float)Width / Scale;
		float DesignHeight = (float)Height / Scale;
		DisplayThreat = DisplayThreat + ((float)ThreatScore() - DisplayThreat) * 0.14f;
		Graphics G(BackBuffer);
		G.SetSmoothingMode(SmoothingModeAntiAlias);
		G.SetTextRenderingHint(TextRenderingHintAntiAlias);
		G.ScaleTransform(Scale, Scale);
		HitCount = 0;
		DrawBackground(G, DesignWidth, DesignHeight);
		DrawLeftRail(G, DesignHeight);
		float ContentX = 116.0f;
		float ContentWidth = DesignWidth - 128.0f;
		DrawTopStrip(G, ContentX, ContentWidth);
		float ContentY = 80.0f;
		float ContentHeight = DesignHeight - 92.0f;
		if (ActiveView == ViewCommand)
		{
			DrawWarRoom(G, ContentX, ContentY, ContentWidth, ContentHeight);
		}
		else if (ActiveView == ViewThreats)
		{
			DrawHeapOps(G, ContentX, ContentY, ContentWidth, ContentHeight);
		}
		else if (ActiveView == ViewRadar)
		{
			DrawRadarNet(G, ContentX, ContentY, ContentWidth, ContentHeight);
		}
		else if (ActiveView == ViewIntel)
		{
			DrawHashView(G, ContentX, ContentY, ContentWidth, ContentHeight);
		}
		else
		{
			DrawSimLab(G, ContentX, ContentY, ContentWidth, ContentHeight);
		}
		DWORD SinceView = GetTickCount() - ViewTick;
		if (ViewTick != 0 && SinceView < 260)
		{
			SolidBrush FadeBrush(Color((BYTE)(180.0f * (1.0f - EaseOutCubic((float)SinceView / 260.0f))), 5, 6, 18));
			G.FillRectangle(&FadeBrush, ContentX, ContentY, ContentWidth, ContentHeight);
		}
		if (DisplayThreat >= 75.0f)
		{
			EdgeGlow(G, DesignWidth, DesignHeight, Danger(), (int)(35.0f + 75.0f * Pulse()), 68.0f);
		}
		DrawToast(G, DesignWidth);
		DrawBootOverlay(G, DesignWidth, DesignHeight);
		if (MouseIn)
		{
			FindHit(MouseDX, MouseDY, HoverId, HoverArg);
		}
		Graphics Screen(Context);
		Screen.DrawImage(BackBuffer, 0, 0, Width, Height);
	}
	void CreateResources()
	{
		Family = new FontFamily(L"Consolas");
		if (Family->GetLastStatus() != Ok)
		{
			delete Family;
			Family = new FontFamily(L"Segoe UI");
		}
		HeroFont = new Font(Family, 34.0f, FontStyleBold, UnitPixel);
		TitleFont = new Font(Family, 24.0f, FontStyleBold, UnitPixel);
		HeadingFont = new Font(Family, 15.0f, FontStyleBold, UnitPixel);
		BoldFont = new Font(Family, 13.0f, FontStyleBold, UnitPixel);
		SmallFont = new Font(Family, 12.0f, FontStyleRegular, UnitPixel);
		TinyFont = new Font(Family, 10.5f, FontStyleRegular, UnitPixel);
		BigFont = new Font(Family, 26.0f, FontStyleBold, UnitPixel);
		NearFormat = new StringFormat();
		NearFormat->SetAlignment(StringAlignmentNear);
		NearFormat->SetLineAlignment(StringAlignmentCenter);
		NearFormat->SetFormatFlags(StringFormatFlagsNoWrap);
		NearFormat->SetTrimming(StringTrimmingEllipsisCharacter);
		CenterFormat = new StringFormat();
		CenterFormat->SetAlignment(StringAlignmentCenter);
		CenterFormat->SetLineAlignment(StringAlignmentCenter);
		CenterFormat->SetFormatFlags(StringFormatFlagsNoWrap);
		CenterFormat->SetTrimming(StringTrimmingEllipsisCharacter);
		FarFormat = new StringFormat();
		FarFormat->SetAlignment(StringAlignmentFar);
		FarFormat->SetLineAlignment(StringAlignmentCenter);
		FarFormat->SetFormatFlags(StringFormatFlagsNoWrap);
		FarFormat->SetTrimming(StringTrimmingEllipsisCharacter);
		WrapFormat = new StringFormat();
		WrapFormat->SetAlignment(StringAlignmentNear);
		WrapFormat->SetLineAlignment(StringAlignmentNear);
	}
	void DestroyResources()
	{
		delete NearFormat;
		delete CenterFormat;
		delete FarFormat;
		delete WrapFormat;
		delete HeroFont;
		delete TitleFont;
		delete HeadingFont;
		delete BoldFont;
		delete SmallFont;
		delete TinyFont;
		delete BigFont;
		delete Family;
		delete BackBuffer;
		BackBuffer = nullptr;
	}
	LRESULT HandleMessage(HWND Handle, UINT Message, WPARAM WParam, LPARAM LParam)
	{
		if (Message == WM_ERASEBKGND)
		{
			return 1;
		}
		else if (Message == WM_PAINT)
		{
			PAINTSTRUCT Paint;
			HDC Context = BeginPaint(Handle, &Paint);
			Render(Context);
			EndPaint(Handle, &Paint);
			return 0;
		}
		else if (Message == WM_TIMER)
		{
			if (LiveMode)
			{
				LiveTicks++;
				if (LiveTicks >= 45)
				{
					LiveTicks = 0;
					if (!System.LiveStep())
					{
						LiveMode = false;
						ShowToast(L"LIVE FEED", L"Alert heap near capacity - stream stopped.", Danger());
					}
					Refresh();
				}
			}
			if (AutoPilot)
			{
				AutoPilotTicks++;
				if (AutoPilotTicks >= 35)
				{
					AutoPilotTicks = 0;
					RunAutoPilotStep();
				}
			}
			if (!IsIconic(Handle))
			{
				InvalidateRect(Handle, NULL, FALSE);
			}
			return 0;
		}
		else if (Message == WM_KEYDOWN)
		{
			if (!BootDone)
			{
				BootDone = true;
				return 0;
			}
			if ((LParam & (1 << 30)) != 0)
			{
				return 0;
			}
			int Key = (int)WParam;
			if (Key >= 'a' && Key <= 'z')
			{
				Key = Key - 'a' + 'A';
			}
			if (Key == 'D')
			{
				OnClick(ButtonDemo, 0);
			}
			else if (Key == 'P')
			{
				OnClick(ButtonProcess, 0);
			}
			else if (Key == 'R')
			{
				OnClick(ButtonReview, 0);
			}
			else if (Key == 'U')
			{
				OnClick(ButtonUndo, 0);
			}
			else if (Key == 'L')
			{
				OnClick(ButtonLive, 0);
			}
			else if (Key == 'T')
			{
				OnClick(ButtonTheme, 0);
			}
			else if (Key == 'A')
			{
				OnClick(ButtonAutoPilot, 0);
			}
			else if (Key == 'N')
			{
				OnClick(ButtonNormal, 0);
			}
			else if (Key == 'E')
			{
				OnClick(ButtonExport, 0);
			}
			else if (Key >= '1' && Key <= '5')
			{
				OnClick(HitView, Key - '1');
			}
			return 0;
		}
		else if (Message == WM_MOUSEMOVE)
		{
			if (!MouseIn)
			{
				MouseIn = true;
				TRACKMOUSEEVENT Track;
				ZeroMemory(&Track, sizeof(Track));
				Track.cbSize = sizeof(Track);
				Track.dwFlags = TME_LEAVE;
				Track.hwndTrack = Handle;
				TrackMouseEvent(&Track);
			}
			MouseDX = (float)(short)LOWORD(LParam) / Scale;
			MouseDY = (float)(short)HIWORD(LParam) / Scale;
			FindHit(MouseDX, MouseDY, HoverId, HoverArg);
			return 0;
		}
		else if (Message == WM_MOUSELEAVE)
		{
			MouseIn = false;
			HoverId = IdNone;
			HoverArg = 0;
			return 0;
		}
		else if (Message == WM_SETCURSOR)
		{
			if (LOWORD(LParam) == HTCLIENT)
			{
				if (HoverId != IdNone)
				{
					SetCursor(LoadCursor(NULL, IDC_HAND));
				}
				else
				{
					SetCursor(LoadCursor(NULL, IDC_ARROW));
				}
				return TRUE;
			}
		}
		else if (Message == WM_LBUTTONDOWN)
		{
			if (!BootDone)
			{
				BootDone = true;
				return 0;
			}
			SetCapture(Handle);
			MouseDX = (float)(short)LOWORD(LParam) / Scale;
			MouseDY = (float)(short)HIWORD(LParam) / Scale;
			FindHit(MouseDX, MouseDY, HoverId, HoverArg);
			PressId = HoverId;
			PressArg = HoverArg;
			return 0;
		}
		else if (Message == WM_LBUTTONUP)
		{
			ReleaseCapture();
			MouseDX = (float)(short)LOWORD(LParam) / Scale;
			MouseDY = (float)(short)HIWORD(LParam) / Scale;
			FindHit(MouseDX, MouseDY, HoverId, HoverArg);
			if (PressId != IdNone && PressId == HoverId && PressArg == HoverArg)
			{
				OnClick(PressId, PressArg);
			}
			PressId = IdNone;
			PressArg = 0;
			return 0;
		}
		else if (Message == WM_DESTROY)
		{
			KillTimer(Handle, 1);
			PostQuitMessage(0);
			return 0;
		}
		return DefWindowProcW(Handle, Message, WParam, LParam);
	}
	static LRESULT CALLBACK WindowProc(HWND Handle, UINT Message, WPARAM WParam, LPARAM LParam)
	{
		CyberGuardApp* Self = (CyberGuardApp*)GetWindowLongPtrW(Handle, GWLP_USERDATA);
		if (Message == WM_NCCREATE)
		{
			CREATESTRUCTW* Info = (CREATESTRUCTW*)LParam;
			Self = (CyberGuardApp*)Info->lpCreateParams;
			SetWindowLongPtrW(Handle, GWLP_USERDATA, (LONG_PTR)Self);
			if (Self != nullptr)
			{
				Self->Window = Handle;
			}
		}
		if (Self != nullptr)
		{
			return Self->HandleMessage(Handle, Message, WParam, LParam);
		}
		return DefWindowProcW(Handle, Message, WParam, LParam);
	}
	int Run()
	{
		SetProcessDPIAware();
		GdiplusStartupInput StartupInput;
		ULONG_PTR Token = 0;
		GdiplusStartup(&Token, &StartupInput, NULL);
		CreateResources();
		Refresh();
		HINSTANCE Instance = GetModuleHandleW(NULL);
		WNDCLASSEXW Class;
		ZeroMemory(&Class, sizeof(Class));
		Class.cbSize = sizeof(Class);
		Class.lpfnWndProc = WindowProc;
		Class.hInstance = Instance;
		Class.hCursor = LoadCursor(NULL, IDC_ARROW);
		Class.lpszClassName = L"CyberGuardSystemWindow";
		RegisterClassExW(&Class);
		RECT WorkArea;
		SystemParametersInfoW(SPI_GETWORKAREA, 0, &WorkArea, 0);
		float AreaWidth = (float)(WorkArea.right - WorkArea.left);
		float AreaHeight = (float)(WorkArea.bottom - WorkArea.top);
		float Fit = SmallerOf(SmallerOf(AreaWidth * 0.94f / 1360.0f, (AreaHeight * 0.94f - 50.0f) / 800.0f), 1.5f);
		RECT Wanted = { 0, 0, (LONG)(1360.0f * Fit), (LONG)(800.0f * Fit) };
		AdjustWindowRect(&Wanted, WS_OVERLAPPEDWINDOW, FALSE);
		int WindowWidth = Wanted.right - Wanted.left;
		int WindowHeight = Wanted.bottom - Wanted.top;
		int WindowX = WorkArea.left + ((int)AreaWidth - WindowWidth) / 2;
		int WindowY = WorkArea.top + ((int)AreaHeight - WindowHeight) / 2;
		HWND Created = CreateWindowExW(0, Class.lpszClassName, L"CyberGuard - AI-Based Cyber Threat Monitoring System", WS_OVERLAPPEDWINDOW | WS_VISIBLE, WindowX, WindowY, WindowWidth, WindowHeight, NULL, NULL, Instance, this);
		int ExitCode = 0;
		if (Created != NULL)
		{
			SetTimer(Created, 1, 33, NULL);
			MSG Message;
			while (GetMessageW(&Message, NULL, 0, 0) > 0)
			{
				TranslateMessage(&Message);
				DispatchMessageW(&Message);
			}
			ExitCode = (int)Message.wParam;
		}
		DestroyResources();
		GdiplusShutdown(Token);
		return ExitCode;
	}
};

int main()
{
	srand((unsigned int)time(nullptr));
	CyberGuardApp* App = new CyberGuardApp();
	int ExitCode = App->Run();
	delete App;
	return ExitCode;
}