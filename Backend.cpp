#include<iostream>
#include<string>
#include<cstdlib>
#include<ctime>
#include<fstream>

using namespace std;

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
		Log.Add("CyberGuard Online.");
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

int ReadInt()
{
	int Value = 0;
	while (!(cin >> Value))
	{
		cin.clear();
		string Discard;
		getline(cin, Discard);
		cout << "Invalid input. Enter a number: ";
	}
	return Value;
}

void ShowMenu()
{
	cout << endl;
	cout << "========================================" << endl;
	cout << "    CYBERGUARD CONSOLE BACKEND MENU     " << endl;
	cout << "========================================" << endl;
	cout << "1.  Generate Normal Traffic (20 events)" << endl;
	cout << "2.  Run Full Demo Scenario" << endl;
	cout << "3.  Inject Specific Attack" << endl;
	cout << "4.  Process Event Queue" << endl;
	cout << "5.  View Top Pending Alerts (Max-Heap)" << endl;
	cout << "6.  Review Next Alert" << endl;
	cout << "7.  Undo Last Action (Stack)" << endl;
	cout << "8.  View / Unblock Blocked IPs" << endl;
	cout << "9.  Network Graph Path Trace (BFS)" << endl;
	cout << "10. View System & Data Structure Stats" << endl;
	cout << "11. View Activity Log" << endl;
	cout << "12. Export Report (cyberguard_report.txt)" << endl;
	cout << "13. Reset System" << endl;
	cout << "0.  Exit" << endl;
	cout << "----------------------------------------" << endl;
	cout << "Enter choice: ";
}

int main()
{
	srand((unsigned int)time(nullptr));
	CyberGuard System;
	bool Running = true;
	while (Running)
	{
		ShowMenu();
		int Choice = ReadInt();
		cout << endl;
		if (Choice == 1)
		{
			System.GenerateTraffic(20);
			cout << "Queued 20 normal traffic events. Queue size: " << System.Incoming.Size() << endl;
		}
		else if (Choice == 2)
		{
			if (System.RunDemo())
			{
				cout << "Full demo executed. Pending alerts: " << System.Alerts.Count << endl;
			}
			else
			{
				cout << "Event queue does not have enough free space. Process events first." << endl;
			}
		}
		else if (Choice == 3)
		{
			cout << "Select Attack Type:" << endl;
			cout << "1. Brute Force" << endl;
			cout << "2. Port Scan" << endl;
			cout << "3. Data Exfiltration" << endl;
			cout << "4. Blacklisted IP Contact" << endl;
			cout << "5. Off-Hours Admin Login" << endl;
			cout << "6. Lateral Movement" << endl;
			cout << "Enter attack choice: ";
			int AttackChoice = ReadInt();
			if (AttackChoice >= 1 && AttackChoice <= 6)
			{
				System.InjectAttack(AttackChoice);
				cout << "Attack payload queued. Queue size: " << System.Incoming.Size() << endl;
			}
			else
			{
				cout << "Invalid attack choice." << endl;
			}
		}
		else if (Choice == 4)
		{
			if (System.Incoming.IsEmpty())
			{
				cout << "Event queue is empty." << endl;
			}
			else
			{
				System.ProcessEvents();
				cout << "Queue processed. Total events processed: " << System.EventsProcessed << " | Pending alerts: " << System.Alerts.Count << endl;
			}
		}
		else if (Choice == 5)
		{
			System.ApplyAging();
			Alert Top[12];
			int Count = System.GetTopAlerts(Top, 12);
			if (Count == 0)
			{
				cout << "No pending alerts in the Max-Heap." << endl;
			}
			else
			{
				cout << "Top Pending Alerts:" << endl;
				for (int i = 0; i < Count; i++)
				{
					cout << (i + 1) << ". Alert #" << Top[i].Id << " | Priority: " << Top[i].Priority << " | " << RuleName(Top[i].Rule) << " | " << Top[i].Offender << " -> " << Top[i].Victim << " | " << FormatTime(Top[i].Time) << endl;
				}
			}
		}
		else if (Choice == 6)
		{
			Alert Current;
			if (!System.TakeNextAlert(Current))
			{
				cout << "No pending alerts to review." << endl;
			}
			else
			{
				cout << "Reviewing Alert #" << Current.Id << endl;
				cout << "Rule        : " << RuleName(Current.Rule) << endl;
				cout << "Priority    : " << Current.Priority << " (Severity " << Current.Severity << ")" << endl;
				cout << "Offender    : " << Current.Offender << endl;
				cout << "Victim      : " << Current.Victim << endl;
				cout << "Time        : " << FormatTime(Current.Time) << endl;
				cout << "Description : " << Current.Description << endl;
				cout << "1. Dismiss   2. Escalate   3. Block IP   4. Defer" << endl;
				cout << "Enter decision: ";
				int Decision = ReadInt();
				if (Decision == 1)
				{
					System.Resolve(Current, DecisionDismiss);
					cout << "Alert #" << Current.Id << " dismissed." << endl;
				}
				else if (Decision == 2)
				{
					System.Resolve(Current, DecisionEscalate);
					cout << "Alert #" << Current.Id << " escalated." << endl;
				}
				else if (Decision == 3)
				{
					System.Resolve(Current, DecisionBlock);
					cout << "Alert #" << Current.Id << " resolved and " << Current.Offender << " blocked." << endl;
				}
				else
				{
					System.Defer(Current);
					cout << "Alert #" << Current.Id << " returned to the heap." << endl;
				}
			}
		}
		else if (Choice == 7)
		{
			if (System.UndoLast())
			{
				cout << "Last analyst action undone." << endl;
			}
			else
			{
				cout << "Undo stack is empty or alert heap is full." << endl;
			}
		}
		else if (Choice == 8)
		{
			string Blocked[20];
			int Total = System.Profiles.CollectBlocked(Blocked, 20);
			if (Total == 0)
			{
				cout << "No IPs are currently blocked." << endl;
			}
			else
			{
				cout << "Blocked IPs:" << endl;
				int Shown = Total;
				if (Shown > 20)
				{
					Shown = 20;
				}
				for (int i = 0; i < Shown; i++)
				{
					cout << (i + 1) << ". " << Blocked[i] << endl;
				}
				cout << "Enter number to unblock (0 to cancel): ";
				int Pick = ReadInt();
				if (Pick >= 1 && Pick <= Shown)
				{
					System.Unblock(Blocked[Pick - 1]);
					cout << Blocked[Pick - 1] << " unblocked." << endl;
				}
			}
		}
		else if (Choice == 9)
		{
			if (System.Network.NodeCount == 0)
			{
				cout << "Network graph is empty. Process events first." << endl;
			}
			else
			{
				cout << "Network Nodes:" << endl;
				for (int i = 0; i < System.Network.NodeCount; i++)
				{
					cout << i << ". " << System.Network.Names[i] << " (Out: " << System.Network.OutDegree[i] << ", In: " << System.Network.InDegree[i] << ")" << endl;
				}
				cout << "Enter source node index: ";
				int SourceIndex = ReadInt();
				cout << "Enter target node index (-1 for reachable blast radius): ";
				int TargetIndex = ReadInt();
				if (SourceIndex < 0 || SourceIndex >= System.Network.NodeCount)
				{
					cout << "Invalid source node index." << endl;
				}
				else if (TargetIndex == -1)
				{
					bool Marked[50];
					int Found = System.Network.Reachable(SourceIndex, Marked);
					cout << System.Network.Names[SourceIndex] << " can reach " << Found << " node(s):" << endl;
					for (int i = 0; i < System.Network.NodeCount; i++)
					{
						if (Marked[i])
						{
							cout << "  -> " << System.Network.Names[i] << endl;
						}
					}
				}
				else if (TargetIndex >= 0 && TargetIndex < System.Network.NodeCount)
				{
					int Path[50];
					int Length = System.Network.ShortestPath(SourceIndex, TargetIndex, Path);
					if (Length == 0)
					{
						cout << "No path found from " << System.Network.Names[SourceIndex] << " to " << System.Network.Names[TargetIndex] << "." << endl;
					}
					else
					{
						cout << "Shortest Path (" << (Length - 1) << " hops): ";
						for (int i = 0; i < Length; i++)
						{
							if (i > 0)
							{
								cout << " -> ";
							}
							cout << System.Network.Names[Path[i]];
						}
						cout << endl;
					}
				}
				else
				{
					cout << "Invalid target node index." << endl;
				}
			}
		}
		else if (Choice == 10)
		{
			cout << "Events Processed : " << System.EventsProcessed << endl;
			cout << "Events Dropped   : " << System.EventsDropped << endl;
			cout << "Alerts Raised    : " << System.AlertsRaised << endl;
			cout << "Auto-Blocks      : " << System.AutoBlocks << endl;
			cout << "Event Queue Size : " << System.Incoming.Size() << " / 500" << endl;
			cout << "Alert Heap Size  : " << System.Alerts.Count << " / 200 (Height: " << System.Alerts.Height() << ")" << endl;
			cout << "Undo Stack Size  : " << System.Undo.Size() << " / 200" << endl;
			cout << "Hash Entries     : " << System.Profiles.Count << " (Load: " << System.Profiles.LoadFactor() << ", Longest Chain: " << System.Profiles.LongestChain() << ")" << endl;
			cout << "Graph Size       : " << System.Network.NodeCount << " nodes, " << System.Network.EdgeCount() << " edges" << endl;
		}
		else if (Choice == 11)
		{
			int Total = System.Log.Size();
			if (Total == 0)
			{
				cout << "Activity log is empty." << endl;
			}
			else
			{
				cout << "Activity Log:" << endl;
				for (int i = 0; i < Total; i++)
				{
					cout << System.Log.At(i) << endl;
				}
			}
		}
		else if (Choice == 12)
		{
			if (System.ExportReport("cyberguard_report.txt"))
			{
				cout << "Report exported to cyberguard_report.txt" << endl;
			}
			else
			{
				cout << "Failed to export report." << endl;
			}
		}
		else if (Choice == 13)
		{
			System.Reset();
			cout << "System reset complete." << endl;
		}
		else if (Choice == 0)
		{
			Running = false;
			cout << "Exiting CyberGuard Console." << endl;
		}
		else
		{
			cout << "Invalid choice. Try again." << endl;
		}
	}
	return 0;
}