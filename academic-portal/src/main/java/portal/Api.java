package portal;
import java.util.*; import org.springframework.dao.DataIntegrityViolationException; import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate; import org.springframework.web.bind.annotation.*; import org.springframework.web.server.ResponseStatusException;
import portal.Sec.U;

@RestController @RequestMapping("/api")
public class Api {
  final JdbcTemplate j; final Sec s;
  static final Set<String> ATT_T = Set.of("Present","Absent","On-Leave","Present Part-Time"), ATT_S = Set.of("Present","Absent","On-Leave");
  Api(JdbcTemplate j, Sec s){ this.j=j; this.s=s; }

  // ---------- helpers: authentication + scope enforcement ----------
  static ResponseStatusException err(int c, String m){ return new ResponseStatusException(HttpStatus.valueOf(c), m); }
  U need(String h, String... roles){ U u=s.auth(h); if(u==null) throw err(401,"Login required");
    if(!u.role().equals("SUPERADMIN") && !Arrays.asList(roles).contains(u.role())) throw err(403,"Role not allowed"); return u; }
  static long L(Map<String,Object> b, String k){ try { return Long.parseLong(String.valueOf(b.get(k))); } catch(Exception e){ throw err(400,"Missing/invalid "+k); } }
  static String S(Map<String,Object> b, String k){ Object o=b.get(k); if(o==null||o.toString().isBlank()) throw err(400,"Missing "+k); return o.toString(); }
  /** School the request acts on: SuperAdmin chooses via schoolId, everyone else is pinned to their own. */
  long sch(U u, Map<String,Object> b){ return u.role().equals("SUPERADMIN") ? L(b,"schoolId") : u.school(); }
  void inSchool(U u, String table, long id){ if(u.role().equals("SUPERADMIN")) return;
    Integer n = j.queryForObject("select count(*) from "+table+" where id=? and school_id=?", Integer.class, id, u.school()); if(n==0) throw err(403,"Outside your school"); }
  boolean teaches(U u, long classId, long courseId){ return u.role().equals("SUPERADMIN") || u.role().equals("ADMIN") ||
    j.queryForObject("select count(*) from teacher_assignments where teacher_id=? and class_id=? and course_id=?", Integer.class, u.id(), classId, courseId)>0; }
  void note(long uid, String m){ j.update("insert into notifications(user_id,message) values(?,?)", uid, m); }
  void audit(U u, String a, String c){ j.update("insert into audit_log(user_id,role,action,context) values(?,?,?,?)", u.id(), u.role(), a, c); }
  Map<String,Object> ok(){ return Map.of("ok",true); }

  // ---------- auth ----------
  @PostMapping("/login") Object login(@RequestBody Map<String,Object> b){
    var r = j.queryForList("select * from users where username=?", S(b,"username"));
    if(r.isEmpty() || !s.verify(S(b,"password"), (String)r.get(0).get("password_hash"))) throw err(401,"Invalid credentials");
    var u = r.get(0); Long sc = u.get("school_id")==null ? null : ((Number)u.get("school_id")).longValue();
    String t = s.open(new U(((Number)u.get("id")).longValue(), sc, (String)u.get("role")));
    return Map.of("token",t,"role",u.get("role"),"name",u.get("full_name"),"schoolId",sc==null?"":sc);
  }
  @PostMapping("/logout") Object logout(@RequestHeader(value="Authorization",required=false) String h){ s.close(h); return ok(); }

  // ---------- SuperAdmin: schools & admins ----------
  @GetMapping("/schools") Object schools(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN");
    return u.role().equals("SUPERADMIN") ? j.queryForList("select * from schools order by id") : j.queryForList("select * from schools where id=?", u.school()); }
  @PostMapping("/schools") Object addSchool(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ need(h); 
    try { j.update("insert into schools(name,address) values(?,?)", S(b,"name"), b.getOrDefault("address","")); } catch(DataIntegrityViolationException e){ throw err(409,"School exists"); } return ok(); }
  @PostMapping("/schools/edit") Object editSchool(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ need(h);
    j.update("update schools set name=?,address=? where id=?", S(b,"name"), b.getOrDefault("address",""), L(b,"id")); return ok(); }
  @PostMapping("/schools/delete") Object delSchool(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ need(h); j.update("delete from schools where id=?", L(b,"id")); return ok(); }
  @GetMapping("/admins") Object admins(@RequestHeader("Authorization") String h){ need(h);
    var rows = j.queryForList("select id,school_id,username,full_name,password_enc from users where role='ADMIN'");
    rows.forEach(r -> r.put("password", s.dec((String)r.remove("password_enc")))); return rows; }
  @PostMapping("/admins") Object addAdmin(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ need(h); long sc=L(b,"schoolId"); String pw=S(b,"password");
    try { j.update("insert into users(school_id,role,username,full_name,password_hash,password_enc,admin_of) values(?,'ADMIN',?,?,?,?,?)", sc, S(b,"username"), S(b,"fullName"), s.hash(pw), s.enc(pw), sc);
    } catch(DataIntegrityViolationException e){ throw err(409,"School already has an Admin (or username taken)"); } return ok(); }
  @PostMapping("/admins/delete") Object delAdmin(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ need(h); j.update("delete from users where id=? and role='ADMIN'", L(b,"id")); return ok(); }

  // ---------- Admin: users, courses, classes, assignments ----------
  @PostMapping("/users") Object addUser(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN");
    String role=S(b,"role"); if(!role.equals("TEACHER")&&!role.equals("STUDENT")) throw err(400,"role must be TEACHER or STUDENT"); String pw=S(b,"password");
    try { j.update("insert into users(school_id,role,username,full_name,password_hash,password_enc) values(?,?,?,?,?,?)", sch(u,b), role, S(b,"username"), S(b,"fullName"), s.hash(pw), s.enc(pw));
    } catch(DataIntegrityViolationException e){ throw err(409,"Username taken"); } return ok(); }
  @GetMapping("/users") Object users(@RequestHeader("Authorization") String h, @RequestParam String role, @RequestParam(required=false) Long schoolId){ U u=need(h,"ADMIN","TEACHER");
    if(u.role().equals("TEACHER") && !role.equals("STUDENT")) throw err(403,"Teachers may list students only");
    long sc = u.role().equals("SUPERADMIN") ? (schoolId==null?-1:schoolId) : u.school();
    var rows = j.queryForList("select id,username,full_name,password_enc from users where role=? and school_id=?", role, sc);
    boolean see = !u.role().equals("TEACHER");
    rows.forEach(r -> { String e=(String)r.remove("password_enc"); if(see) r.put("password", s.dec(e)); }); return rows; }
  @PostMapping("/users/delete") Object delUser(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); inSchool(u,"users",L(b,"id"));
    j.update("delete from users where id=? and role in ('TEACHER','STUDENT')", L(b,"id")); return ok(); }
  @PostMapping("/users/password") Object resetPw(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); inSchool(u,"users",L(b,"id")); String pw=S(b,"password");
    j.update("update users set password_hash=?,password_enc=? where id=? and role in ('TEACHER','STUDENT')", s.hash(pw), s.enc(pw), L(b,"id")); return ok(); }
  @PostMapping("/courses") Object addCourse(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN");
    try { j.update("insert into courses(school_id,name) values(?,?)", sch(u,b), S(b,"name")); } catch(DataIntegrityViolationException e){ throw err(409,"Exists"); } return ok(); }
  @PostMapping("/courses/delete") Object delCourse(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); inSchool(u,"courses",L(b,"id")); j.update("delete from courses where id=?", L(b,"id")); return ok(); }
  @GetMapping("/courses") Object courses(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN","TEACHER","STUDENT"); return j.queryForList("select * from courses where school_id=?", u.school()); }
  @PostMapping("/classes") Object addClass(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); long g=L(b,"grade"); if(g<1||g>12) throw err(400,"Grade 1-12");
    try { j.update("insert into classes(school_id,grade_no,section,academic_year) values(?,?,?,?)", sch(u,b), g, S(b,"section"), L(b,"year")); } catch(DataIntegrityViolationException e){ throw err(409,"Exists"); } return ok(); }
  @PostMapping("/classes/delete") Object delClass(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); inSchool(u,"classes",L(b,"id")); j.update("delete from classes where id=?", L(b,"id")); return ok(); }
  @GetMapping("/classes") Object classes(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN","TEACHER","STUDENT");
    if(u.role().equals("TEACHER")) return j.queryForList("select distinct c.*,co.id course_id,co.name course from classes c join teacher_assignments t on t.class_id=c.id join courses co on co.id=t.course_id where t.teacher_id=?", u.id());
    if(u.role().equals("STUDENT")) return j.queryForList("select c.* from classes c join enrollments e on e.class_id=c.id where e.student_id=?", u.id());
    return j.queryForList("select * from classes where school_id=?", u.school()); }
  @PostMapping("/assign") Object assign(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); // only Admin controls teacher subject/grade assignment
    long t=L(b,"teacherId"), c=L(b,"courseId"), k=L(b,"classId"); inSchool(u,"users",t); inSchool(u,"courses",c); inSchool(u,"classes",k);
    j.update("merge into teacher_assignments(teacher_id,course_id,class_id) key(teacher_id,course_id,class_id) values(?,?,?)", t,c,k); return ok(); }
  @PostMapping("/assign/delete") Object unassign(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); inSchool(u,"users",L(b,"teacherId"));
    j.update("delete from teacher_assignments where teacher_id=? and course_id=? and class_id=?", L(b,"teacherId"), L(b,"courseId"), L(b,"classId")); return ok(); }

  // ---------- Enrollment, marks, attendance ----------
  @PostMapping("/enroll") Object enroll(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN","TEACHER");
    long st=L(b,"studentId"), k=L(b,"classId"); inSchool(u,"users",st); inSchool(u,"classes",k);
    if(u.role().equals("TEACHER") && j.queryForObject("select count(*) from teacher_assignments where teacher_id=? and class_id=?", Integer.class, u.id(), k)==0) throw err(403,"Not your class");
    j.update("merge into enrollments(student_id,class_id,roll_no,status) key(student_id,class_id) values(?,?,?,?)", st,k,b.getOrDefault("rollNo",""),b.getOrDefault("status","Active")); return ok(); }
  @PostMapping("/marks") Object setMark(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER"); // Admin may NOT alter marks
    if(u.role().equals("ADMIN")) throw err(403,"Admins cannot alter marks"); long k=L(b,"classId"), c=L(b,"courseId");
    if(!teaches(u,k,c)) throw err(403,"Not assigned to this subject/class");
    if(j.queryForObject("select count(*) from enrollments where student_id=? and class_id=?", Integer.class, L(b,"studentId"), k)==0) throw err(403,"Student not in class");
    j.update("merge into marks(student_id,course_id,class_id,exam,score,max_score) key(student_id,course_id,exam) values(?,?,?,?,?,?)", L(b,"studentId"), c, k, S(b,"exam"), Double.parseDouble(S(b,"score")), Double.parseDouble(String.valueOf(b.getOrDefault("max",100))));
    note(L(b,"studentId"), "New mark posted for "+S(b,"exam")); return ok(); }
  @PostMapping("/marks/delete") Object delMark(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER");
    var m = j.queryForList("select class_id,course_id from marks where id=?", L(b,"id")); if(m.isEmpty()) throw err(404,"None");
    if(!teaches(u,((Number)m.get(0).get("class_id")).longValue(),((Number)m.get(0).get("course_id")).longValue())) throw err(403,"Not yours"); j.update("delete from marks where id=?", L(b,"id")); return ok(); }
  @GetMapping("/marks") Object marks(@RequestHeader("Authorization") String h, @RequestParam(required=false) Long studentId){ U u=need(h,"STUDENT","TEACHER","ADMIN");
    String q="select m.id,m.student_id,u.full_name student,co.name course,m.exam,m.score,m.max_score from marks m join users u on u.id=m.student_id join courses co on co.id=m.course_id ";
    if(u.role().equals("STUDENT")) return j.queryForList(q+"where m.student_id=?", u.id());               // own marks only
    if(u.role().equals("TEACHER")) return j.queryForList(q+"where exists(select 1 from teacher_assignments t where t.teacher_id=? and t.class_id=m.class_id and t.course_id=m.course_id)", u.id());
    return j.queryForList(q+"where u.school_id=?"+(studentId==null?"":" and m.student_id="+studentId), u.school()); } // Admin: read-only
  @PostMapping("/attendance") Object attend(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER");
    String st=S(b,"status"); if(!ATT_S.contains(st)) throw err(400,"Status must be Present/Absent/On-Leave"); long k=L(b,"classId"), c=L(b,"courseId");
    if(!teaches(u,k,c)) throw err(403,"Not your class/subject");
    if(j.queryForObject("select count(*) from enrollments where student_id=? and class_id=?", Integer.class, L(b,"studentId"), k)==0) throw err(403,"Student not in class");
    j.update("merge into attendance(student_id,class_id,course_id,day,status) key(student_id,course_id,day) values(?,?,?,cast(? as date),?)", L(b,"studentId"), k, c, S(b,"day"), st); return ok(); }
  @GetMapping("/attendance") Object myAttendance(@RequestHeader("Authorization") String h){ U u=need(h,"STUDENT");
    return j.queryForList("select a.day,co.name course,a.status from attendance a join courses co on co.id=a.course_id where a.student_id=? order by a.day desc", u.id()); }
  @PostMapping("/teacher-attendance") Object tAttend(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); inSchool(u,"users",L(b,"teacherId"));
    if(!ATT_T.contains(S(b,"status"))) throw err(400,"Present/Absent/On-Leave/Present Part-Time"); 
    j.update("merge into teacher_attendance(teacher_id,day,status) key(teacher_id,day) values(?,cast(? as date),?)", L(b,"teacherId"), S(b,"day"), S(b,"status")); return ok(); }

  // ---------- Assignments, announcements, board ----------
  @PostMapping("/assignments") Object addAsg(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER"); long k=L(b,"classId"), c=L(b,"courseId");
    if(!teaches(u,k,c)) throw err(403,"Not your class/subject");
    j.update("insert into assignments(class_id,course_id,teacher_id,kind,title,body,deadline) values(?,?,?,?,?,?,cast(? as timestamp))", k,c,u.id(),b.getOrDefault("kind","ASSIGNMENT"),S(b,"title"),b.getOrDefault("body",""),S(b,"deadline").replace('T',' ')); return ok(); }
  @PostMapping("/assignments/delete") Object delAsg(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER");
    j.update("delete from assignments where id=? and (teacher_id=? or ?)", L(b,"id"), u.id(), u.role().equals("SUPERADMIN")); return ok(); }
  @GetMapping("/assignments") Object asgs(@RequestHeader("Authorization") String h){ U u=need(h,"TEACHER","STUDENT");
    if(u.role().equals("TEACHER")) return j.queryForList("select * from assignments where teacher_id=?", u.id());
    return j.queryForList("select a.id,a.title,a.kind,a.deadline,co.name course from assignments a join courses co on co.id=a.course_id join enrollments e on e.class_id=a.class_id where e.student_id=?", u.id()); }
  @PostMapping("/submit") Object submit(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"STUDENT"); // create or edit own submission
    var a = j.queryForList("select a.deadline from assignments a join enrollments e on e.class_id=a.class_id where a.id=? and e.student_id=?", L(b,"assignmentId"), u.id());
    if(a.isEmpty()) throw err(403,"Not your assignment");
    if(j.queryForObject("select count(*) from assignments where id=? and deadline < current_timestamp", Integer.class, L(b,"assignmentId"))>0) throw err(403,"Deadline passed: submissions are closed");
    j.update("merge into submissions(assignment_id,student_id,content,updated_at) key(assignment_id,student_id) values(?,?,?,current_timestamp)", L(b,"assignmentId"), u.id(), S(b,"content")); return ok(); }
  @PostMapping("/submit/delete") Object unsubmit(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"STUDENT");
    if(j.queryForObject("select count(*) from assignments where id=? and deadline < current_timestamp", Integer.class, L(b,"assignmentId"))>0) throw err(403,"Deadline passed");
    j.update("delete from submissions where assignment_id=? and student_id=?", L(b,"assignmentId"), u.id()); return ok(); }
  @PostMapping("/announcements") Object announce(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN","TEACHER"); long sc=sch(u,b);
    if(u.role().equals("ADMIN")||u.role().equals("SUPERADMIN")){ j.update("insert into announcements(school_id,class_id,author_id,title,body,picture_url) values(?,null,?,?,?,?)", sc,u.id(),S(b,"title"),b.getOrDefault("body",""),b.getOrDefault("pictureUrl","")); return ok(); }
    var mine = j.queryForList("select distinct class_id from teacher_assignments where teacher_id=?", u.id()); // class-wide or "all my classes at once"
    List<Long> targets = new ArrayList<>(); if("ALL".equals(b.get("classId"))) mine.forEach(m -> targets.add(((Number)m.get("class_id")).longValue()));
    else { long k=L(b,"classId"); if(mine.stream().noneMatch(m -> ((Number)m.get("class_id")).longValue()==k)) throw err(403,"Not your class"); targets.add(k); }
    targets.forEach(k -> j.update("insert into announcements(school_id,class_id,author_id,title,body) values(?,?,?,?,?)", sc,k,u.id(),S(b,"title"),b.getOrDefault("body",""))); return ok(); }
  @PostMapping("/announcements/delete") Object delAnn(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN","TEACHER");
    j.update("delete from announcements where id=? and (author_id=? or (school_id=? and ?))", L(b,"id"), u.id(), u.school(), u.role().equals("ADMIN")); return ok(); }
  @GetMapping("/announcements") Object anns(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN","TEACHER","STUDENT");
    return j.queryForList("select a.* from announcements a where a.school_id=? and (a.class_id is null or a.class_id in (select class_id from enrollments where student_id=? union select class_id from teacher_assignments where teacher_id=?) or ?) order by created_at desc", u.school(), u.id(), u.id(), u.role().equals("ADMIN")); }
  @PostMapping("/board") Object post(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"STUDENT","TEACHER"); long k=L(b,"classId"), c=L(b,"courseId");
    boolean ok = u.role().equals("TEACHER") ? teaches(u,k,c) : j.queryForObject("select count(*) from enrollments where student_id=? and class_id=?", Integer.class, u.id(), k)>0;
    if(!ok) throw err(403,"Not in this subject"); j.update("insert into board_messages(class_id,course_id,user_id,body) values(?,?,?,?)", k,c,u.id(),S(b,"body")); return ok(); }
  @GetMapping("/board") Object board(@RequestHeader("Authorization") String h, @RequestParam long classId, @RequestParam long courseId){ U u=need(h,"STUDENT","TEACHER");
    boolean ok = u.role().equals("TEACHER") ? teaches(u,classId,courseId) : j.queryForObject("select count(*) from enrollments where student_id=? and class_id=?", Integer.class, u.id(), classId)>0;
    if(!ok) throw err(403,"Not in this subject"); return j.queryForList("select b.body,b.created_at,u.full_name from board_messages b join users u on u.id=b.user_id where class_id=? and course_id=? order by b.id desc", classId, courseId); }

  // ---------- Fees & payments ----------
  @PostMapping("/fees") Object setFees(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); long st=L(b,"studentId"); inSchool(u,"users",st);
    j.update("merge into fees(student_id,total,paid) key(student_id) values(?,?,?)", st, Double.parseDouble(S(b,"total")), Double.parseDouble(S(b,"paid")));
    note(st, "Your fee record was updated. Remaining dues: "+(Double.parseDouble(S(b,"total"))-Double.parseDouble(S(b,"paid")))); return ok(); }
  @GetMapping("/fees") Object fees(@RequestHeader("Authorization") String h){ U u=need(h,"STUDENT","ADMIN");
    if(u.role().equals("STUDENT")) return j.queryForList("select total,paid,total-paid due from fees where student_id=?", u.id());
    return j.queryForList("select u.id,u.full_name,f.total,f.paid,f.total-f.paid due from fees f join users u on u.id=f.student_id where u.school_id=?", u.school()); }
  @PostMapping("/pay") Object pay(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"STUDENT"); String m=S(b,"method");
    if(!m.equals("Cash")&&!m.equals("Online")) throw err(400,"Cash or Online"); j.update("insert into payments(student_id,amount,method) values(?,?,?)", u.id(), Double.parseDouble(S(b,"amount")), m);
    j.queryForList("select id from users where role='ADMIN' and school_id=?", u.school()).forEach(a -> note(((Number)a.get("id")).longValue(), "Payment awaiting verification")); return ok(); }
  @GetMapping("/payments") Object payments(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN");
    return j.queryForList("select p.*,u.full_name from payments p join users u on u.id=p.student_id where u.school_id=? order by p.id desc", u.school()); }
  @PostMapping("/payments/verify") Object verify(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN");
    var p = j.queryForList("select p.student_id,p.amount from payments p join users x on x.id=p.student_id where p.id=? and x.school_id=? and p.status='Pending'", L(b,"id"), u.school());
    if(p.isEmpty()) throw err(404,"No pending payment in your school"); long st=((Number)p.get(0).get("student_id")).longValue();
    j.update("update payments set status='Verified' where id=?", L(b,"id")); j.update("update fees set paid=paid+? where student_id=?", p.get(0).get("amount"), st); note(st,"Your payment was verified"); return ok(); }

  // ---------- Teacher salary & leave ----------
  @PostMapping("/salaries") Object salary(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); long t=L(b,"teacherId"); inSchool(u,"users",t);
    j.update("merge into salaries(teacher_id,month,amount,status) key(teacher_id,month) values(?,?,?,'Ready')", t, S(b,"month"), Double.parseDouble(S(b,"amount"))); note(t,"Salary for "+S(b,"month")+" is ready to collect"); return ok(); }
  @GetMapping("/salaries") Object mySalary(@RequestHeader("Authorization") String h){ U u=need(h,"TEACHER","ADMIN");
    return u.role().equals("TEACHER") ? j.queryForList("select * from salaries where teacher_id=?", u.id())
      : j.queryForList("select s.*,x.full_name from salaries s join users x on x.id=s.teacher_id where x.school_id=?", u.school()); }
  @PostMapping("/salaries/collect") Object collect(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER"); String m=S(b,"method");
    if(!m.equals("Cash")&&!m.equals("Online")) throw err(400,"Cash or Online"); j.update("update salaries set status='Collected',method=? where id=? and teacher_id=? and status='Ready'", m, L(b,"id"), u.id()); return ok(); }
  @PostMapping("/leave") Object leave(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"TEACHER");
    j.update("insert into leave_requests(teacher_id,from_day,to_day,reason) values(?,cast(? as date),cast(? as date),?)", u.id(), S(b,"from"), S(b,"to"), b.getOrDefault("reason",""));
    j.queryForList("select id from users where role='ADMIN' and school_id=?", u.school()).forEach(a -> note(((Number)a.get("id")).longValue(), "New teacher leave request")); return ok(); }
  @GetMapping("/leave") Object leaves(@RequestHeader("Authorization") String h){ U u=need(h,"TEACHER","ADMIN");
    return u.role().equals("TEACHER") ? j.queryForList("select * from leave_requests where teacher_id=?", u.id())
      : j.queryForList("select l.*,x.full_name from leave_requests l join users x on x.id=l.teacher_id where x.school_id=?", u.school()); }
  @PostMapping("/leave/decide") Object decide(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN"); String d=S(b,"decision");
    if(!d.equals("Approved")&&!d.equals("Rejected")) throw err(400,"Approved/Rejected");
    var r = j.queryForList("select l.teacher_id from leave_requests l join users x on x.id=l.teacher_id where l.id=? and x.school_id=?", L(b,"id"), u.school()); if(r.isEmpty()) throw err(404,"None in your school");
    j.update("update leave_requests set status=? where id=?", d, L(b,"id")); note(((Number)r.get(0).get("teacher_id")).longValue(), "Your leave request was "+d.toLowerCase()); return ok(); }

  // ---------- Notifications ----------
  @GetMapping("/notifications") Object notes(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN","TEACHER","STUDENT");
    return j.queryForList("select * from notifications where user_id=? order by id desc limit 50", u.id()); }
  @GetMapping("/notifications/unread") Object unread(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN","TEACHER","STUDENT");
    return Map.of("n", j.queryForObject("select count(*) from notifications where user_id=? and is_read=false", Integer.class, u.id())); }
  @PostMapping("/notifications/read") Object readAll(@RequestHeader("Authorization") String h){ U u=need(h,"ADMIN","TEACHER","STUDENT");
    j.update("update notifications set is_read=true where user_id=?", u.id()); return ok(); }

  // ---------- Clearance-aware AI guide: every data lookup is bound to the caller's id/school/assignments ----------
  @PostMapping("/ai") Object ai(@RequestHeader("Authorization") String h, @RequestBody Map<String,Object> b){ U u=need(h,"ADMIN","TEACHER","STUDENT"); String q=S(b,"message").toLowerCase(); String a; String role=u.role();
    audit(u,"AI_ASK", q.length()>300?q.substring(0,300):q);
    boolean other = q.matches(".*(other student|everyone|all students|classmate|another school|other school).*") && role.equals("STUDENT");
    if(q.contains("password") && !(role.equals("ADMIN")||role.equals("SUPERADMIN"))) a = "Passwords are only visible to your school Admin. Ask them to reset yours if needed.";
    else if(other || (q.contains("other school") && !role.equals("SUPERADMIN"))) a = "I can only share information from your own account and school scope.";
    else if(q.contains("fee")||q.contains("due")) a = role.equals("STUDENT") ? j.queryForList("select total-paid d from fees where student_id=?", u.id()).stream().findFirst().map(m->"Your remaining dues: "+m.get("d")+". Use Fees → Pay (Cash/Online); the Admin verifies it.").orElse("No fee record yet.")
        : role.equals("ADMIN") ? "Fees tab: set totals/paid (students are notified) and verify Cash/Online payments." : "Fee records are visible to students and your Admin only.";
    else if(q.contains("salary")) a = role.equals("TEACHER") ? j.queryForList("select month,amount,status from salaries where teacher_id=? order by month desc", u.id()).toString()+" — collect via Salary tab (Cash/Online)." : "Salary details are visible to the teacher concerned and the school Admin.";
    else if(q.contains("mark")||q.contains("result")||q.contains("grade")) a = role.equals("STUDENT") ? "Your marks: "+j.queryForList("select co.name,m.exam,m.score from marks m join courses co on co.id=m.course_id where m.student_id=?", u.id())
        : role.equals("TEACHER") ? "Marks tab lets you add/edit marks only for subjects and classes the Admin assigned to you." : "Admins can view marks and reports but not change them.";
    else if(q.contains("attendance")) a = role.equals("STUDENT") ? "Your attendance: "+j.queryForList("select status,count(*) n from attendance where student_id=? group by status", u.id()) : role.equals("TEACHER") ? "Use Attendance to mark Present/Absent/On-Leave for your own classes." : "Use Teacher Attendance: Present, Absent, On-Leave, Present Part-Time.";
    else if(q.contains("assignment")||q.contains("deadline")) a = role.equals("STUDENT") ? "Open Assignments, submit or edit before the deadline. Upcoming: "+j.queryForList("select a.title,a.deadline from assignments a join enrollments e on e.class_id=a.class_id where e.student_id=? and a.deadline>current_timestamp", u.id()) : "Teachers create assignments/tests in Assignments for their own classes.";
    else if(q.contains("class")||q.contains("subject")) a = role.equals("TEACHER") ? "Your assignments: "+j.queryForList("select co.name subject,c.grade_no,c.section from teacher_assignments t join courses co on co.id=t.course_id join classes c on c.id=t.class_id where t.teacher_id=?", u.id()) : role.equals("STUDENT") ? "Your classes: "+j.queryForList("select c.grade_no,c.section from enrollments e join classes c on c.id=e.class_id where e.student_id=?", u.id()) : "Use Courses, Classes and Assign tabs to manage structure.";
    else a = switch(role){ case "ADMIN" -> "As Admin you manage teachers, students, courses, classes (1–12), assignments, teacher attendance, leave, fees and salaries for your school. Ask about any of these.";
      case "TEACHER" -> "As Teacher you manage marks, attendance, assignments and announcements for your assigned classes, plus salary and leave. Ask about any of these.";
      default -> "As Student you can submit assignments, view attendance, marks and fees, pay dues, and post on subject boards. Ask about any of these."; };
    return Map.of("answer", a); }
}
